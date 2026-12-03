# mole-plugin

An MCP server that fetches URLs protected by [MoLE] (Moderation of unLinkable Endorsements). When a site's Moderator challenges a request, the server pays with an anonymous credential redeemed from a World ID endorsement, so the site learns that a World ID holder made the request, not which one.

It implements the -01 drafts ([Protocols], [HTTP Transport]) with [mole-p256-rs], which hasn't been audited, and runs on Linux and macOS.

## Install

You need a World ID account, Rust 1.89 or later from [rustup](https://rustup.rs), and a C compiler: the Xcode Command Line Tools on macOS (`xcode-select --install`), or `build-essential` on Debian and Ubuntu.

1. Install the server, which cargo puts in `~/.cargo/bin`:

   ```sh
   cargo install --git https://github.com/aurel-fr/mole-plugin --locked
   ```

   The plugin runs `mole-plugin` from `PATH`, so `command -v mole-plugin` must find it in the shell you start the agent from.

2. Install the plugin.

   Claude Code:

   ```sh
   claude plugin marketplace add aurel-fr/mole-plugin
   claude plugin install mole-plugin@mole-plugin
   ```

   `claude mcp list` should then show `plugin:mole-plugin:mole` as connected.

   Codex:

   ```sh
   codex plugin marketplace add aurel-fr/mole-plugin
   codex plugin add mole-plugin@mole-plugin
   ```

   `codex mcp list` should then show `mole`.

   Other MCP clients: run `mole-plugin` as a stdio server.

3. Set any [configuration](#configuration) you need, then start a new agent session and ask it to get a MoLE endorsement. The first time, it gives you a World ID link: open it and approve.

To update the server, run the `cargo install` command again with `--force`.

## Tools

- `mole_fetch(url)`: GETs a URL, paying the MoLE challenge if it returns one.
- `mole_get_endorsements(count)`: gets endorsements ahead of time, so that a grant's timing can't link it to the fetch that redeems it.
- `mole_finish_sign_in(callback_url)`: finishes a sign-in with the callback URL the browser ended on, when that page didn't load.

## Configuration

Set these in the environment you start the agent from, for example in your shell profile:

| Variable | Default |
| --- | --- |
| `MOLE_MODERATOR_CONFIGURATION_URL` | None. Set it to the configuration URL of the Moderator that challenges the sites you fetch. |
| `WORLD_IDP_ISSUER` | `https://auth.world.org`. Use `https://sandbox.auth.world.org` for the sandbox. |
| `MOLE_STATE_FILE` | `$XDG_STATE_HOME/mole-plugin/state.json`, else `~/.local/state/mole-plugin/state.json` |
| `MOLE_OAUTH_CALLBACK_PORT` | Any free port, for the sign-in callback on 127.0.0.1. |

The state file is readable only by you and holds endorsements, credentials and the World ID token.

## Development

```sh
cargo test
```

`docs/client.json` is the OAuth client metadata, served by GitHub Pages.

## License

MIT OR Apache-2.0.

[MoLE]: https://datatracker.ietf.org/doc/html/draft-jms-mole-architecture-01
[Protocols]: https://datatracker.ietf.org/doc/html/draft-jms-mole-protocols-01
[HTTP Transport]: https://datatracker.ietf.org/doc/html/draft-jms-mole-http-transport-01
[mole-p256-rs]: https://github.com/Moderation-of-unLinkable-Endorsements/mole-p256-rs
