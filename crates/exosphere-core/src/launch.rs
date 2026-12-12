// SPDX-License-Identifier: AGPL-3.0-only
//! How each server type is started and stopped.
//!
//! A [`LaunchSpec`] is plain data: what to run, where, with which arguments,
//! and how to stop it cleanly. The supervisor turns it into a process.

use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;

use crate::limits::ServerLimits;
use crate::sandbox;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopMethod {
    /// Write this line to the server's console (Minecraft: `stop`).
    StdinCommand(String),
    /// No console command exists. Unix: SIGTERM. Windows has no equivalent for
    /// a background process, so the whole process tree is terminated.
    Terminate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
    pub stop: StopMethod,
    /// How long to wait after a polite stop before the process tree is killed.
    pub stop_timeout: Duration,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LaunchError {
    #[error("jar file must be a single file name ending in .jar, got {0:?}")]
    BadJarName(String),
    #[error("start command is empty")]
    EmptyCommand,
    #[error("start command has an unterminated quote")]
    UnterminatedQuote,
    #[error("start command is too long (at most {MAX_ARGUMENTS_LEN} characters)")]
    ArgumentsTooLong,
    #[error("start command has too many parts (at most {MAX_ARGUMENT_WORDS})")]
    TooManyArguments,
    #[error("start command contains a control character")]
    ControlCharacter,
}

/// Longest start command, in characters.
pub const MAX_ARGUMENTS_LEN: usize = 1000;
/// Most words a start command may have.
pub const MAX_ARGUMENT_WORDS: usize = 64;

/// Checks and splits the arguments that follow a registered runtime, as the
/// Startup screen stores them. No shell is involved: the words are passed to
/// the program as they are, so quotes group words and nothing else expands.
pub fn parse_arguments(arguments: &str) -> Result<Vec<String>, LaunchError> {
    if arguments.chars().count() > MAX_ARGUMENTS_LEN {
        return Err(LaunchError::ArgumentsTooLong);
    }
    if arguments.chars().any(char::is_control) {
        return Err(LaunchError::ControlCharacter);
    }
    let words = split_command(arguments)?;
    if words.len() > MAX_ARGUMENT_WORDS {
        return Err(LaunchError::TooManyArguments);
    }
    Ok(words)
}

/// The arguments a Java server starts with until someone sets its own.
pub fn java_default_arguments(jar: &str, limits: &ServerLimits) -> String {
    let heap = java_heap_mib(limits.memory_mib);
    format!("-Xms{}M -Xmx{heap}M -jar {jar} nogui", heap.min(128))
}

/// Runs `program` (a runtime the host admin registered) with the start
/// command's words. The arguments must not be empty.
pub fn runtime_spec(
    program: &Path,
    arguments: &str,
    cwd: &Path,
    stop: StopMethod,
    stop_timeout: Duration,
) -> Result<LaunchSpec, LaunchError> {
    let args = parse_arguments(arguments)?;
    if args.is_empty() {
        return Err(LaunchError::EmptyCommand);
    }
    Ok(LaunchSpec {
        program: program.to_path_buf(),
        args,
        cwd: cwd.to_path_buf(),
        env: vec![],
        stop,
        stop_timeout,
    })
}

/// Smallest heap given to a Java server.
const MIN_HEAP_MIB: u64 = 256;

/// Java heap for a memory limit. The Job Object caps the whole process, and a
/// JVM uses memory outside the heap too (metaspace, threads, buffers), so the
/// heap is set below the cap: the limit minus the larger of 512 MiB or 1/8.
/// These are starting values to tune against a real server.
pub fn java_heap_mib(limit_mib: u64) -> u64 {
    let headroom = (limit_mib / 8).max(512);
    limit_mib
        .saturating_sub(headroom)
        .max(MIN_HEAP_MIB)
        .min(limit_mib)
}

pub fn java_spec(
    java: &Path,
    server_dir: &Path,
    jar: &str,
    limits: &ServerLimits,
) -> Result<LaunchSpec, LaunchError> {
    let parts =
        sandbox::clean_relative(jar).map_err(|_| LaunchError::BadJarName(jar.to_string()))?;
    let jar_ok = parts.len() == 1 && parts[0].to_ascii_lowercase().ends_with(".jar");
    if !jar_ok {
        return Err(LaunchError::BadJarName(jar.to_string()));
    }
    let heap = java_heap_mib(limits.memory_mib);
    Ok(LaunchSpec {
        program: java.to_path_buf(),
        args: vec![
            format!("-Xms{}M", heap.min(128)),
            format!("-Xmx{heap}M"),
            "-jar".into(),
            parts[0].clone(),
            "nogui".into(),
        ],
        cwd: server_dir.to_path_buf(),
        env: vec![],
        stop: StopMethod::StdinCommand("stop".into()),
        stop_timeout: Duration::from_secs(30),
    })
}

/// The official Bedrock Dedicated Server reads `stop` from its console.
pub fn bedrock_spec(exe: &Path, server_dir: &Path) -> LaunchSpec {
    LaunchSpec {
        program: exe.to_path_buf(),
        args: vec![],
        cwd: server_dir.to_path_buf(),
        env: vec![],
        stop: StopMethod::StdinCommand("stop".into()),
        stop_timeout: Duration::from_secs(30),
    }
}

/// A Discord bot or any other program started from a command line.
pub fn custom_spec(
    command_line: &str,
    cwd: &Path,
    env: Vec<(String, String)>,
) -> Result<LaunchSpec, LaunchError> {
    let mut words = split_command(command_line)?;
    if words.is_empty() {
        return Err(LaunchError::EmptyCommand);
    }
    let program = PathBuf::from(words.remove(0));
    Ok(LaunchSpec {
        program,
        args: words,
        cwd: cwd.to_path_buf(),
        env,
        stop: StopMethod::Terminate,
        stop_timeout: Duration::from_secs(10),
    })
}

/// Splits a command line into words. Whitespace separates words and double
/// quotes group them. A backslash is an ordinary character, so Windows paths
/// work, except that `\"` is a literal quote.
pub fn split_command(line: &str) -> Result<Vec<String>, LaunchError> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut in_quote = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
                in_word = true;
            }
            '"' => {
                in_quote = !in_quote;
                in_word = true;
            }
            c if c.is_whitespace() && !in_quote => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if in_quote {
        return Err(LaunchError::UnterminatedQuote);
    }
    if in_word {
        words.push(cur);
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(mib: u64) -> ServerLimits {
        ServerLimits {
            memory_mib: mib,
            cpu_cores: 2,
            disk_gib: 10,
        }
    }

    #[test]
    fn heap_leaves_room_for_the_jvm() {
        assert_eq!(java_heap_mib(6144), 5376); // 6 GiB: minus 768
        assert_eq!(java_heap_mib(2048), 1536); // 2 GiB: minus 512
        assert_eq!(java_heap_mib(1024), 512);
        assert_eq!(java_heap_mib(512), 256); // floor
        assert_eq!(java_heap_mib(128), 128); // never above the limit
        for mib in [128, 256, 512, 1024, 4096, 65536] {
            assert!(java_heap_mib(mib) <= mib);
        }
    }

    #[test]
    fn java_command_matches_the_startup_screen() {
        let spec = java_spec(
            Path::new("runtimes/java-21/bin/java"),
            Path::new("srv"),
            "server.jar",
            &limits(6144),
        )
        .unwrap();
        assert_eq!(
            spec.args,
            ["-Xms128M", "-Xmx5376M", "-jar", "server.jar", "nogui"]
        );
        assert_eq!(spec.stop, StopMethod::StdinCommand("stop".into()));
        assert_eq!(spec.cwd, Path::new("srv"));
    }

    #[test]
    fn default_java_arguments_match_the_java_spec() {
        let l = limits(6144);
        let spec = java_spec(Path::new("java"), Path::new("srv"), "server.jar", &l).unwrap();
        assert_eq!(
            java_default_arguments("server.jar", &l),
            spec.args.join(" ")
        );
    }

    #[test]
    fn start_command_arguments_are_checked_and_split_without_a_shell() {
        assert_eq!(
            parse_arguments(r#"-jar "my server.jar" nogui"#).unwrap(),
            ["-jar", "my server.jar", "nogui"]
        );
        // Nothing expands: these reach the program as plain text.
        assert_eq!(
            parse_arguments("a; rm -rf / $HOME `x` | y").unwrap().len(),
            8
        );
        assert_eq!(parse_arguments("a\nb"), Err(LaunchError::ControlCharacter));
        assert_eq!(parse_arguments("a\0b"), Err(LaunchError::ControlCharacter));
        assert_eq!(
            parse_arguments(&"x".repeat(MAX_ARGUMENTS_LEN + 1)),
            Err(LaunchError::ArgumentsTooLong)
        );
        assert_eq!(
            parse_arguments(&"x ".repeat(MAX_ARGUMENT_WORDS + 1)),
            Err(LaunchError::TooManyArguments)
        );
        assert_eq!(
            parse_arguments("\"open"),
            Err(LaunchError::UnterminatedQuote)
        );
    }

    #[test]
    fn runtime_spec_needs_arguments_and_keeps_the_program() {
        let spec = runtime_spec(
            Path::new("C:/rt/node.exe"),
            "bot.js --prod",
            Path::new("srv"),
            StopMethod::Terminate,
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(spec.program, Path::new("C:/rt/node.exe"));
        assert_eq!(spec.args, ["bot.js", "--prod"]);
        assert_eq!(
            runtime_spec(
                Path::new("node"),
                "  ",
                Path::new("srv"),
                StopMethod::Terminate,
                Duration::from_secs(1)
            ),
            Err(LaunchError::EmptyCommand)
        );
    }

    #[test]
    fn jar_name_cannot_be_a_path_or_a_different_file() {
        for bad in [
            "../evil.jar",
            "sub/server.jar",
            r"C:\x.jar",
            "server.exe",
            "",
            "server.jar:x",
        ] {
            assert!(
                matches!(
                    java_spec(Path::new("java"), Path::new("."), bad, &limits(2048)),
                    Err(LaunchError::BadJarName(_))
                ),
                "{bad:?}"
            );
        }
        assert!(java_spec(
            Path::new("java"),
            Path::new("."),
            "Paper-1.21.4-232.JAR",
            &limits(2048)
        )
        .is_ok());
    }

    #[test]
    fn bedrock_stops_with_the_console_command() {
        let spec = bedrock_spec(Path::new("bedrock_server.exe"), Path::new("srv"));
        assert_eq!(spec.stop, StopMethod::StdinCommand("stop".into()));
        assert!(spec.args.is_empty());
    }

    #[test]
    fn command_lines_split_like_the_startup_screen_expects() {
        assert_eq!(
            split_command("node index.js").unwrap(),
            ["node", "index.js"]
        );
        assert_eq!(
            split_command(r#""C:\Program Files\nodejs\node.exe" index.js"#).unwrap(),
            [r"C:\Program Files\nodejs\node.exe", "index.js"]
        );
        assert_eq!(
            split_command(r#"python -u "my bot.py" --flag"#).unwrap(),
            ["python", "-u", "my bot.py", "--flag"]
        );
        assert_eq!(
            split_command(r#"echo say\"hi\""#).unwrap(),
            ["echo", r#"say"hi""#]
        );
        assert_eq!(split_command("  a   b  ").unwrap(), ["a", "b"]);
        assert_eq!(split_command(r#"a "" b"#).unwrap(), ["a", "", "b"]);
        assert_eq!(split_command("").unwrap(), Vec::<String>::new());
        assert_eq!(
            split_command(r#"a "b c"#),
            Err(LaunchError::UnterminatedQuote)
        );
    }

    #[test]
    fn custom_spec_uses_terminate_and_keeps_env() {
        let spec = custom_spec(
            "node index.js",
            Path::new("bot"),
            vec![("LOG_LEVEL".into(), "info".into())],
        )
        .unwrap();
        assert_eq!(spec.program, Path::new("node"));
        assert_eq!(spec.args, ["index.js"]);
        assert_eq!(spec.stop, StopMethod::Terminate);
        assert_eq!(spec.env, [("LOG_LEVEL".to_string(), "info".to_string())]);
        assert_eq!(
            custom_spec("   ", Path::new("."), vec![]),
            Err(LaunchError::EmptyCommand)
        );
    }
}
