//! The Mole HTTP authentication scheme and the `Mole-Credential` field ([HTTP Transport §3]).
//!
//! [HTTP Transport §3]: https://datatracker.ietf.org/doc/html/draft-jms-mole-http-transport-01#section-3

use reqwest::header::{HeaderMap, WWW_AUTHENTICATE};

use crate::wire::base64url;

pub const MOLE_CREDENTIAL: &str = "mole-credential";

/// auth-params, with lowercased names.
type Params = Vec<(String, String)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Endorse,
    Redeem,
    Challenge,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Challenge {
    pub operation: Operation,
    pub protocol_type: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CredentialField {
    Response(u16, Vec<u8>),
    /// Empty for a recorded NoUpdate.
    Update(u16, Vec<u8>),
}

/// Every well-formed Mole challenge in the `WWW-Authenticate` fields. Clients ignore malformed ones.
pub fn challenges(headers: &HeaderMap) -> Vec<Challenge> {
    headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(parse_challenge_list)
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Mole"))
        .filter_map(|(_, params)| parse_challenge(&params?))
        .collect()
}

/// The `Mole-Credential` field, which carries exactly one parameter and appears once (HTTP Transport §4).
/// A malformed field counts as absent.
pub fn credential_field(headers: &HeaderMap) -> Option<CredentialField> {
    let mut values = headers.get_all(MOLE_CREDENTIAL).iter();
    let (value, None) = (values.next()?, values.next()) else {
        return None;
    };
    let [(name, payload)] = parse_params(value.to_str().ok()?)?.try_into().ok()?;
    let payload = base64url::decode(&payload)?;
    match payload_name(&name)? {
        ("response", protocol_type) => Some(CredentialField::Response(protocol_type, payload)),
        ("update", protocol_type) => Some(CredentialField::Update(protocol_type, payload)),
        _ => None,
    }
}

/// Formats `Mole name-T="payload", ...`, quoting every value so that empty payloads are quoted too.
pub fn authorization(params: &[(&str, u16, &[u8])]) -> String {
    let params: Vec<String> = params
        .iter()
        .map(|(name, protocol_type, payload)| {
            format!(
                "{name}-{protocol_type:04x}=\"{}\"",
                base64url::encode(payload)
            )
        })
        .collect();
    format!("Mole {}", params.join(", "))
}

/// Reads a challenge's one payload parameter. Duplicate names, malformed type suffixes and type 0 make it malformed.
fn parse_challenge(params: &[(String, String)]) -> Option<Challenge> {
    let mut payload = None;
    for (index, (name, value)) in params.iter().enumerate() {
        if params[..index].iter().any(|(seen, _)| seen == name) {
            return None;
        }
        let operation = match payload_name(name) {
            Some(("endorse", protocol_type)) => (Operation::Endorse, protocol_type),
            Some(("redeem", protocol_type)) => (Operation::Redeem, protocol_type),
            Some(("challenge", protocol_type)) => (Operation::Challenge, protocol_type),
            _ if ["endorse-", "redeem-", "challenge-"]
                .iter()
                .any(|prefix| name.starts_with(prefix)) =>
            {
                return None;
            }
            _ => continue, // Unknown parameters, such as realm.
        };
        if payload.replace((operation, value)).is_some() {
            return None;
        }
    }
    let ((operation, protocol_type), value) = payload?;
    Some(Challenge {
        operation,
        protocol_type,
        payload: base64url::decode(value)?,
    })
}

/// Splits `<operation>-<four hex digits>` into the operation and a nonzero type.
fn payload_name(name: &str) -> Option<(&str, u16)> {
    let (operation, digits) = name.rsplit_once('-')?;
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let protocol_type = u16::from_str_radix(digits, 16).ok()?;
    (protocol_type != 0).then_some((operation, protocol_type))
}

/// Parses a challenge list (RFC 9110 §11.6.1) into schemes and their auth-params, or `None` for a token68 challenge.
fn parse_challenge_list(text: &str) -> Vec<(String, Option<Params>)> {
    let mut challenges: Vec<(String, Option<Params>)> = Vec::new();
    let Some(elements) = split_list(text) else {
        return challenges;
    };
    for element in elements {
        if let Some(param) = parse_param(element) {
            match challenges.last_mut() {
                Some((_, Some(params))) => params.push(param),
                _ => return challenges, // A parameter before any scheme or after a token68 makes the rest unparseable.
            }
            continue;
        }
        let (scheme, rest) = element.split_once([' ', '\t']).unwrap_or((element, ""));
        let rest = rest.trim_matches([' ', '\t']);
        let params = match rest {
            "" => Some(Vec::new()),
            rest => parse_param(rest).map(|param| vec![param]),
        };
        challenges.push((scheme.to_owned(), params));
    }
    challenges
}

fn parse_params(text: &str) -> Option<Params> {
    split_list(text)?.into_iter().map(parse_param).collect()
}

/// Parses `auth-param = token BWS "=" BWS ( token / quoted-string )`.
fn parse_param(element: &str) -> Option<(String, String)> {
    let (name, value) = element.split_once('=')?;
    let name = name.trim_end_matches([' ', '\t']);
    if name.is_empty() || !name.bytes().all(is_tchar) {
        return None;
    }
    let value = value.trim_start_matches([' ', '\t']);
    let value = match value.strip_prefix('"') {
        Some(quoted) => unquote(quoted)?,
        None if !value.is_empty() && value.bytes().all(is_tchar) => value.to_owned(),
        None => return None,
    };
    Some((name.to_ascii_lowercase(), value))
}

/// Reads a quoted-string after its opening quote. The closing quote must end the element.
fn unquote(quoted: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push(chars.next()?),
            '"' => return chars.as_str().is_empty().then_some(out),
            c => out.push(c),
        }
    }
    None
}

/// Splits on commas outside quoted strings and drops empty elements, or returns `None` for an unterminated quote.
fn split_list(text: &str) -> Option<Vec<&str>> {
    let mut elements = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (index, c) in text.char_indices() {
        match (quoted, escaped, c) {
            (true, true, _) => escaped = false,
            (true, false, '\\') => escaped = true,
            (_, false, '"') => quoted = !quoted,
            (false, _, ',') => {
                elements.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return None;
    }
    elements.push(&text[start..]);
    Some(
        elements
            .into_iter()
            .map(|element| element.trim_matches([' ', '\t']))
            .filter(|element| !element.is_empty())
            .collect(),
    )
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

#[cfg(test)]
mod tests {
    use reqwest::header::HeaderValue;

    use super::*;

    fn headers(name: &'static str, values: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn challenges_reads_several_challenges_in_one_field() {
        let headers = headers(
            WWW_AUTHENTICATE.as_str(),
            &[r#"Bearer realm="api", Mole challenge-0001="AAE", realm="x", Mole REDEEM-0002="AA""#],
        );
        assert_eq!(
            challenges(&headers),
            vec![
                Challenge {
                    operation: Operation::Challenge,
                    protocol_type: 1,
                    payload: vec![0, 1]
                },
                Challenge {
                    operation: Operation::Redeem,
                    protocol_type: 2,
                    payload: vec![0]
                },
            ]
        );
    }

    #[test]
    fn challenges_reads_quoted_commas_and_separate_fields() {
        let headers = headers(
            WWW_AUTHENTICATE.as_str(),
            &[
                r#"Mole realm="a,b", endorse-0002="""#,
                "Mole challenge-0001=AAE",
            ],
        );
        assert_eq!(
            challenges(&headers),
            vec![
                Challenge {
                    operation: Operation::Endorse,
                    protocol_type: 2,
                    payload: vec![]
                },
                Challenge {
                    operation: Operation::Challenge,
                    protocol_type: 1,
                    payload: vec![0, 1]
                },
            ]
        );
    }

    #[test]
    fn challenges_skips_malformed_challenges() {
        let headers = headers(
            WWW_AUTHENTICATE.as_str(),
            &[
                r#"Mole challenge-0001="AA", challenge-0001="AA""#, // Duplicate name.
                r#"Mole challenge-001="AA""#,                       // Three digits.
                r#"Mole challenge-0000="AA""#,                      // Type 0.
                r#"Mole challenge-0001="AB""#,                      // Noncanonical base64url.
                r#"Mole challenge-0001="AA", redeem-0002="AA""#,    // Two payloads.
                r#"Mole redeem-0002="AA""#,
            ],
        );
        assert_eq!(
            challenges(&headers),
            vec![Challenge {
                operation: Operation::Redeem,
                protocol_type: 2,
                payload: vec![0]
            }]
        );
    }

    #[test]
    fn credential_field_reads_one_parameter() {
        assert_eq!(
            credential_field(&headers(MOLE_CREDENTIAL, &[r#"update-0001="AAE""#])),
            Some(CredentialField::Update(1, vec![0, 1]))
        );
        assert_eq!(
            credential_field(&headers(MOLE_CREDENTIAL, &[r#"update-0001="""#])),
            Some(CredentialField::Update(1, vec![]))
        );
        assert_eq!(
            credential_field(&headers(MOLE_CREDENTIAL, &[r#"response-0001="AA""#])),
            Some(CredentialField::Response(1, vec![0]))
        );
        assert_eq!(
            credential_field(&headers(
                MOLE_CREDENTIAL,
                &[r#"update-0001="AA""#, r#"update-0001="AA""#]
            )),
            None
        );
        assert_eq!(
            credential_field(&headers(
                MOLE_CREDENTIAL,
                &[r#"update-0001="AA", response-0001="AA""#]
            )),
            None
        );
    }

    #[test]
    fn authorization_quotes_every_payload() {
        assert_eq!(
            authorization(&[("redeem", 2, &[0, 1]), ("credential-request", 1, &[])]),
            r#"Mole redeem-0002="AAE", credential-request-0001="""#
        );
    }
}
