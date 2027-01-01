//! `gateway run`: starts a program with the stored proxy setting if the running gateway confirms
//! the port of the door. A child module of `door`.

use super::*;

/// How long the whole answer of the gateway to the question of `run` may take.
const DOOR_QUERY_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

/// Why `run` does not start the program although the stored setting belongs to the door in the
/// files.
enum Unconfirmed {
    /// Nobody accepts at the socket of the home: the gateway is not running.
    NotRunning,
    /// The gateway accepts but does not confirm the port of the stored setting.
    Port(NonZeroU16),
}

impl Unconfirmed {
    /// The message with what helps, without `error: `.
    fn message(&self) -> String {
        const SO: &str = "so that the proxy setting goes only to the gateway";
        match self {
            Self::NotRunning => format!("the gateway is not running - start it first, {SO}"),
            Self::Port(port) => {
                format!("the gateway does not confirm port {port} - restart it first, {SO}")
            }
        }
    }
}

/// Whether the running gateway of the home `home` confirms that its door listens on `port`. It asks
/// `GET /admin/door` at the socket of the home (`cli_util.rs::connect_running_daemon`), and only an
/// answer that passes [`confirms_port`] confirms it.
///
/// Only the own account can create that socket (home 0700, I-16); the question contains no secret.
fn gateway_confirms(
    home: crate::cli_util::AbsolutePath<'_>,
    port: NonZeroU16,
) -> Result<(), Unconfirmed> {
    let mut stream =
        crate::cli_util::connect_running_daemon(home).map_err(|_| Unconfirmed::NotRunning)?;
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "DOOR_QUERY_WITHIN is a constant of 10 s, never a value of the daemon"
    )]
    let deadline = std::time::Instant::now() + DOOR_QUERY_WITHIN;
    let answer = crate::wire::send_door_query(&mut stream)
        .and_then(|()| crate::wire::read_response(&stream, deadline));
    match answer {
        Ok((_, body)) if confirms_port(&body, port) => Ok(()),
        Ok(_) | Err(_) => Err(Unconfirmed::Port(port)),
    }
}

/// Whether the body of an answer of `GET /admin/door` confirms the port `port`: the status is `ok`
/// and `bound_port` in the body is `port`, as `proxy_admin_routes.rs::handle_door_show` writes it;
/// any other form confirms nothing.
fn confirms_port(body: &[u8], port: NonZeroU16) -> bool {
    let Ok(answer) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let bound = answer
        .get("body")
        .and_then(|body| body.get("bound_port"))
        .and_then(serde_json::Value::as_u64);
    answer.get("status").and_then(serde_json::Value::as_str) == Some("ok")
        && bound == Some(u64::from(port.get()))
}

/// The variables that `run` sets to the URL of the stored setting, each in both spellings:
/// `HTTPS_PROXY` for the tunnels, and `HTTP_PROXY`, `FTP_PROXY` and `ALL_PROXY`. So a tool that
/// respects them sends `http://`, `ftp://` and other protocols to the door too, instead of around
/// the gateway; the door accepts only `CONNECT` and checks every target.
const RUN_PROXY_VARIABLES: [&str; 8] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "FTP_PROXY",
    "ftp_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// `BROWSER` for the program of `run`: the command `true` starts no browser. One that the program
/// starts, for a login for example, would inherit the proxy setting and be stuck at the door, which
/// asks for a credential that a browser does not read from the environment. Without a browser the
/// program shows the address itself.
const RUN_BROWSER: &str = "true";

/// `CLAUDE_CODE_PLUGIN_PREFER_HTTPS` for the program of `run`: with `1` Claude Code gets the
/// sources of plugins from GitHub only over HTTPS, which means with the proxy setting. Without it,
/// it checks and gets them over ssh too, which ignores the proxy setting and connects around the
/// gateway.
const RUN_PLUGIN_PREFER_HTTPS: &str = "1";

/// `NODE_USE_ENV_PROXY` for the program of `run`: with `1` Node uses the proxy setting for `fetch`
/// (from v24.0.0) and for the global agents of `http` and `https` (from v24.5.0 and v22.21.0).
/// Without it Node ignores the setting and connects around the gateway. An agent of its own without
/// `proxyEnv` and a raw socket connect directly even with it.
const RUN_NODE_USE_ENV_PROXY: &str = "1";

/// The switches with which Claude Code hands the session to a program that may already run:
/// `--tmux` to a tmux server, `--desktop` to the app Claude Desktop. There it runs with the
/// environment of that program, without the proxy setting of `run`, and goes around the gateway.
const RUN_HANDOVER_SWITCHES: [&str; 2] = ["--tmux", "--desktop"];

/// Whether `argument` is one of the [`RUN_HANDOVER_SWITCHES`], alone or with `=` and a
/// value.
fn hands_over(argument: &str) -> bool {
    RUN_HANDOVER_SWITCHES.iter().any(|switch| {
        argument
            .strip_prefix(switch)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
    })
}

/// `gateway run <program> [<argument> ...]`: replaces the process with the program (exec through
/// `PATH`), with the umask and the environment of the call. In the environment it sets:
/// - every variable of [`RUN_PROXY_VARIABLES`] to the URL of the stored setting;
/// - `NO_PROXY` and `no_proxy` ([`no_proxy_value`]);
/// - `BROWSER` ([`RUN_BROWSER`]), `CLAUDE_CODE_PLUGIN_PREFER_HTTPS` ([`RUN_PLUGIN_PREFER_HTTPS`])
///   and `NODE_USE_ENV_PROXY` ([`RUN_NODE_USE_ENV_PROXY`]).
///
/// What comes before the start, each with exit 1 and the reason if it fails:
/// - No argument hands the session over ([`hands_over`]); this is checked before anything is read
///   or asked.
/// - The files load, and the stored setting belongs to the open door ([`stored_for_the_door`]).
/// - The running gateway confirms the port ([`gateway_confirms`]); otherwise another program could
///   hold the port and get the targets and the credential.
///
/// If the start fails, the exit code is 127 if there is no such program and 126 otherwise (as for
/// the `env` of POSIX).
///
/// LIMIT: if the gateway stops after it has confirmed the port, nothing checks the port
/// again.
///
/// LIMIT (I-8): the standard library copies the values of the environment into buffers of its own.
/// The exec replaces them with the process; if it fails, they are dropped without being zeroed, and
/// the process ends right after that.
pub(crate) fn cmd_run(
    home: crate::cli_util::AbsolutePath<'_>,
    program: &str,
    args: &[String],
    umask: crate::boot::CallerUmask,
) -> i32 {
    use std::os::unix::process::CommandExt;
    if args.iter().any(|argument| hands_over(argument)) {
        diag!(
            "error: {} hand the session to a program that already runs, without the proxy setting - start it without them",
            RUN_HANDOVER_SWITCHES.join(" and ")
        );
        return 1;
    }
    let stored = match stored_for_the_door(home.as_path()) {
        Ok(stored) => stored,
        Err(code) => return code,
    };
    if let Err(unconfirmed) = gateway_confirms(home, stored.port) {
        diag!("error: {}", unconfirmed.message());
        return 1;
    }
    let setting = stored.token.proxy_setting(stored.port);
    #[expect(
        clippy::string_slice,
        reason = "proxy_setting begins with SCHEME, and \"HTTPS_PROXY=\" is its ASCII beginning"
    )]
    let url = &setting["HTTPS_PROXY=".len()..];
    let no_proxy = no_proxy_value();
    let mut command = std::process::Command::new(program);
    command.args(args);
    for name in RUN_PROXY_VARIABLES {
        command.env(name, url);
    }
    command
        .env("NO_PROXY", &no_proxy)
        .env("no_proxy", &no_proxy)
        .env("BROWSER", RUN_BROWSER)
        .env("CLAUDE_CODE_PLUGIN_PREFER_HTTPS", RUN_PLUGIN_PREFER_HTTPS)
        .env("NODE_USE_ENV_PROXY", RUN_NODE_USE_ENV_PROXY);
    umask.restore();
    let error = command.exec();
    diag!(
        "error: cannot start '{}': {}",
        sanitize_cli_echo(program),
        sanitize_cli_echo(&error.to_string())
    );
    if error.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    }
}
