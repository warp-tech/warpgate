/// The target's shell interprets the command, so a command it could expand
/// into a second one is not a transfer
pub(super) fn is_scp_transfer(command: &str) -> bool {
    let mut args = command.split_ascii_whitespace();
    command.chars().all(is_inert_in_shell) && args.next() == Some("scp") && is_scp_server_mode(args)
}

/// Quotes, globs and braces only shape arguments. Excluded is everything
/// that chains, substitutes or redirects in sh, zsh, fish or csh:
/// `; & | < > $ ( )`, backticks and line breaks. `^` pipes in the Bourne
/// shell and redirects in older fish
fn is_inert_in_shell(c: char) -> bool {
    c.is_alphanumeric() || " \t-_./,:@+%=~'\"\\*?[]{}!#".contains(c)
}

/// `scp -t` and `scp -f` are the remote ends of a transfer. Without either,
/// scp is a client, and `-S` or `-o ProxyCommand` run arbitrary programs.
/// The mode flag must precede the first path. A getopt that does not
/// permute treats a later `-t` as a path
fn is_scp_server_mode<'a>(args: impl Iterator<Item = &'a str>) -> bool {
    let mut server_mode = false;
    for flags in args.map_while(|arg| arg.strip_prefix('-')) {
        if flags == "-" {
            break;
        }
        if flags.is_empty() || !flags.chars().all(|c| "dfpqrtv".contains(c)) {
            return false;
        }
        server_mode |= flags.contains(['t', 'f']);
    }
    server_mode
}

#[cfg(test)]
mod tests {
    use super::is_scp_transfer;

    #[test]
    fn recognizes_scp_transfers_only() {
        for command in [
            "scp -t /tmp/upload",
            "scp -f /tmp/download",
            "scp -v -r -p -d -t -- /tmp/upload",
            "scp -rpt 'directory with spaces'",
            "scp -f *.txt",
            "scp -t -- -S",
        ] {
            assert!(is_scp_transfer(command), "{command}");
        }

        for command in [
            "",
            "scp",
            "scp ",
            "scp /tmp/a host:/tmp/b",
            "scp -S /tmp/program a host:b",
            "scp -oProxyCommand=id a host:b",
            "scp -oProxyCommand=id a -t",
            "scp -S /tmp/program -t /tmp",
            "scp - -t /tmp",
            "scp-other -t /tmp",
            "echo scp -t /tmp",
            "/tmp/scp -t /tmp",
            "scp -t /tmp; sh -i",
            "scp -t /tmp && id",
            "scp -t /tmp | id",
            "scp -t /tmp > output",
            "scp -t /tmp\nid",
            "scp -t $(id)",
            "scp -t `id`",
            "scp -t (id)",
            "scp -t =(id)",
            "scp -t /tmp ^ id",
        ] {
            assert!(!is_scp_transfer(command), "{command}");
        }
    }
}
