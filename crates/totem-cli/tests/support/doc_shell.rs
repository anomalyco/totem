//! Reading the shell commands the docs show, the way a shell would split them.
//!
//! Shared by the checks that every documented `totem` and `totemd` command parses with the
//! real command-line definitions (`crates/totem-cli/tests/doc_commands.rs` and
//! `crates/totem-daemon/tests/example_configs.rs`).

/// A fenced shell block and the 1-based line its fence opens on.
pub struct ShellBlock {
    pub line: usize,
    pub text: String,
}

/// Shell code blocks in a Markdown document: ```sh, ```bash or ```shell.
pub fn shell_blocks(markdown: &str) -> Vec<ShellBlock> {
    let mut blocks = Vec::new();
    let mut current: Option<ShellBlock> = None;
    for (index, line) in markdown.lines().enumerate() {
        let trimmed = line.trim();
        match current.as_mut() {
            Some(block) if trimmed.starts_with("```") => {
                blocks.push(ShellBlock { line: block.line, text: std::mem::take(&mut block.text) });
                current = None;
            }
            Some(block) => {
                block.text.push_str(line);
                block.text.push('\n');
            }
            None if matches!(trimmed, "```sh" | "```bash" | "```shell") => {
                current = Some(ShellBlock { line: index + 1, text: String::new() });
            }
            None => {}
        }
    }
    blocks
}

/// One shell command found in the docs: where it is and its words.
#[derive(Debug, PartialEq)]
pub struct DocCommand {
    /// 1-based line in the Markdown file.
    pub line: usize,
    pub words: Vec<String>,
}

/// Pure: every command in shell blocks that runs `program`, as words, the way the shell would
/// split them. Placeholders like `<bridge address>` count as one word; heredoc bodies,
/// redirections and what follows `;`, `&&`, `||`, `|` or `&` are handled; `sudo -u <user>`,
/// `nohup` and `docker [compose] exec [-T] <service>` in front are skipped.
pub fn shell_commands(markdown: &str, program: &str) -> Vec<DocCommand> {
    let mut found = Vec::new();
    for block in shell_blocks(markdown) {
        let mut heredoc_end: Option<String> = None;
        let mut pending = String::new();
        let mut pending_line = 0;
        for (offset, raw) in block.text.lines().enumerate() {
            if let Some(end) = &heredoc_end {
                if raw.trim() == end {
                    heredoc_end = None;
                }
                continue;
            }
            if pending.is_empty() {
                pending_line = block.line + 1 + offset;
            }
            if let Some(stripped) = raw.strip_suffix('\\') {
                pending.push_str(stripped);
                pending.push(' ');
                continue;
            }
            pending.push_str(raw);
            let line = std::mem::take(&mut pending);
            if let Some(at) = line.find("<<") {
                let marker = line[at + 2..].trim().trim_start_matches('-').trim_matches(|c| c == '\'' || c == '"');
                heredoc_end = Some(marker.split_whitespace().next().unwrap_or("EOF").to_string());
            }
            for segment in segments(&line) {
                let mut words = segment.as_slice();
                loop {
                    match words {
                        [first, rest @ ..] if first == "nohup" => words = rest,
                        [sudo, flag, _user, rest @ ..] if sudo == "sudo" && flag == "-u" => words = rest,
                        [sudo, rest @ ..] if sudo == "sudo" => words = rest,
                        [docker, compose, exec, t, _service, rest @ ..]
                            if docker == "docker" && compose == "compose" && exec == "exec" && t == "-T" =>
                        {
                            words = rest
                        }
                        [docker, compose, exec, _service, rest @ ..]
                            if docker == "docker" && compose == "compose" && exec == "exec" =>
                        {
                            words = rest
                        }
                        [docker, exec, _container, rest @ ..] if docker == "docker" && exec == "exec" => words = rest,
                        _ => break,
                    }
                }
                if words.first().is_some_and(|w| w == program) {
                    found.push(DocCommand { line: pending_line, words: words.to_vec() });
                }
            }
        }
    }
    found
}

/// Pure: a command line split into commands, each as words. Quotes group words, `<...>`
/// placeholders are one word, and a redirection ends a command's words.
fn segments(line: &str) -> Vec<Vec<String>> {
    let mut all = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut redirected = false;
    let mut chars = line.chars().peekable();
    let finish_word = |word: &mut String, in_word: &mut bool, words: &mut Vec<String>, redirected: bool| {
        if *in_word && !redirected {
            words.push(std::mem::take(word));
        }
        word.clear();
        *in_word = false;
    };
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                in_word = true;
                for inner in chars.by_ref() {
                    if inner == c {
                        break;
                    }
                    word.push(inner);
                }
            }
            '<' if chars.peek().is_some_and(|n| n.is_alphanumeric()) => {
                in_word = true;
                word.push('<');
                for inner in chars.by_ref() {
                    word.push(inner);
                    if inner == '>' {
                        break;
                    }
                }
            }
            '#' if !in_word => break,
            '>' | '<' => {
                if word.chars().all(|d| d.is_ascii_digit()) {
                    word.clear();
                    in_word = false;
                }
                finish_word(&mut word, &mut in_word, &mut words, redirected);
                redirected = true;
                while chars.peek().is_some_and(|n| *n == '>' || *n == '&') {
                    chars.next();
                }
            }
            ';' | '|' | '&' => {
                finish_word(&mut word, &mut in_word, &mut words, redirected);
                if chars.peek() == Some(&c) {
                    chars.next();
                }
                if !words.is_empty() {
                    all.push(std::mem::take(&mut words));
                }
                redirected = false;
            }
            c if c.is_whitespace() => {
                let was_redirect_target = redirected && in_word;
                finish_word(&mut word, &mut in_word, &mut words, redirected);
                if was_redirect_target {
                    // The file a redirection names is not a word of the command; the
                    // command's own words are already complete.
                }
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    finish_word(&mut word, &mut in_word, &mut words, redirected);
    if !words.is_empty() {
        all.push(words);
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_commands_are_split_like_the_shell_splits_them() {
        let doc = "```sh\nnohup totemd > ~/totemd.log 2>&1 &\nsleep 5; totem status && totem devices --room \"living room\"\nsudo -u totem totemd check --config /etc/totem/totem.toml\ndocker compose exec -T totem totemd backup create --passphrase-stdin \\\n  --output /var/lib/totem/backups/home.totembak\ncat >> totem.toml <<'EOF'\ntotem = \"not a command\"\nEOF\ntotemd vault seal-secret --name <secret name> --allowed-host <device address> # a comment\n```\n";
        let totemd: Vec<Vec<String>> = shell_commands(doc, "totemd").into_iter().map(|c| c.words).collect();
        let w = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
        assert_eq!(
            totemd,
            vec![
                w("totemd"),
                w("totemd check --config /etc/totem/totem.toml"),
                w("totemd backup create --passphrase-stdin --output /var/lib/totem/backups/home.totembak"),
                vec!["totemd".into(), "vault".into(), "seal-secret".into(), "--name".into(), "<secret name>".into(), "--allowed-host".into(), "<device address>".into()],
            ]
        );
        let totem: Vec<Vec<String>> = shell_commands(doc, "totem").into_iter().map(|c| c.words).collect();
        assert_eq!(totem, vec![w("totem status"), vec!["totem".into(), "devices".into(), "--room".into(), "living room".into()]]);
    }
}
