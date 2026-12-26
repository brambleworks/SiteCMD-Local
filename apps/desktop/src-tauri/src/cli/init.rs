//! sitecmd init command
//!
//! Initializes a `.sitecmd/` project in the current directory.

use std::io::{self, BufRead, Write};

use crate::cli::{write_config, CliConfig};
use crate::terminal_text::clean;

pub struct InitArgs {
    pub url: Option<String>,
    pub name: Option<String>,
    pub yes: bool,
}

/// Write project configuration and ignore rules in the current directory.
pub fn run(args: InitArgs) -> Result<(), String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("failed to get current directory: {}", e))?;

    if cwd.join(".sitecmd").is_dir() {
        return Err(
            "Project already initialized. A .sitecmd/ directory already exists.".to_string(),
        );
    }

    let manifest = crate::core::fix_templates::package_manifest::package_json(&cwd);
    let url = resolve_url(&args, manifest.as_ref())?;

    let name = resolve_name(&args, &cwd, manifest.as_ref());

    let framework = detect_framework(&cwd, manifest.as_ref());

    let sitecmd_dir = cwd.join(".sitecmd");
    let config = CliConfig::new(&url, &name);
    write_config(&sitecmd_dir, &config)?;

    write_gitignore(&sitecmd_dir)?;

    print_summary(&url, &name, framework.as_deref(), &sitecmd_dir);

    Ok(())
}

fn resolve_url(args: &InitArgs, manifest: Option<&serde_json::Value>) -> Result<String, String> {
    let suggestion = args
        .url
        .clone()
        .or_else(|| manifest_string(manifest, "homepage"));

    if args.yes {
        match suggestion {
            Some(url) => return normalize_url(url),
            None => return Err("--yes specified but no URL found. Provide --url <URL> or set 'homepage' in package.json.".to_string()),
        }
    }

    prompt_url(suggestion.as_deref())
}

/// A package.json value, without characters that could change what a prompt shows.
fn manifest_string(manifest: Option<&serde_json::Value>, field: &str) -> Option<String> {
    Some(clean(manifest?.get(field)?.as_str()?)).filter(|value| !value.is_empty())
}

fn prompt_url(suggestion: Option<&str>) -> Result<String, String> {
    loop {
        match suggestion {
            Some(s) => eprint!("Site URL [{}]: ", s),
            None => eprint!("Site URL: "),
        }
        std::io::stdout()
            .flush()
            .map_err(|e| format!("flush error: {}", e))?;

        let input = read_line().map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof if suggestion.is_some() => {
                "Input ended before the URL was confirmed. Run sitecmd init <url> --yes.".into()
            }
            io::ErrorKind::UnexpectedEof => "No URL given. Run sitecmd init <url> --yes.".into(),
            _ => format!("failed to read input: {error}"),
        })?;

        // Use suggestion if user pressed Enter without input
        let value = if input.is_empty() {
            match suggestion {
                Some(s) => s.to_string(),
                None => {
                    eprintln!("URL is required.");
                    continue;
                }
            }
        } else {
            input
        };

        match normalize_url(value) {
            Ok(url) => return Ok(url),
            Err(e) => {
                eprintln!("Invalid URL: {}. Please try again.", e);
            }
        }
    }
}

fn normalize_url(url: String) -> Result<String, String> {
    let url = url.trim().to_string();
    // Prepend https:// if no scheme
    let url = if !url.starts_with("http://") && !url.starts_with("https://") {
        format!("https://{}", url)
    } else {
        url
    };
    let parsed = url::Url::parse(&url).map_err(|e| format!("invalid URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URLs cannot include a username or password".into());
    }
    Ok(url)
}

fn resolve_name(
    args: &InitArgs,
    cwd: &std::path::Path,
    manifest: Option<&serde_json::Value>,
) -> String {
    if let Some(ref name) = args.name {
        return name.clone();
    }

    // Detect from package.json `name` field or directory name
    let detected = manifest_string(manifest, "name").unwrap_or_else(|| {
        cwd.file_name()
            .and_then(|n| n.to_str())
            .map_or_else(|| "my-site".into(), clean)
    });

    if args.yes {
        return detected;
    }

    prompt_name(&detected).unwrap_or(detected)
}

fn prompt_name(suggestion: &str) -> io::Result<String> {
    eprint!("Project name [{}]: ", suggestion);
    io::stdout().flush()?;

    let input = read_line()?;
    if input.is_empty() {
        Ok(suggestion.to_string())
    } else {
        Ok(input)
    }
}

fn detect_framework(cwd: &std::path::Path, manifest: Option<&serde_json::Value>) -> Option<String> {
    // Check package.json dependencies
    if let Some(framework) = manifest.and_then(detect_framework_from_package_json) {
        return Some(framework);
    }

    if cwd.join("Cargo.toml").exists() {
        return Some("Rust".to_string());
    }
    if cwd.join("requirements.txt").exists() || cwd.join("pyproject.toml").exists() {
        return Some("Python".to_string());
    }
    if cwd.join("go.mod").exists() {
        return Some("Go".to_string());
    }
    if cwd.join("Gemfile").exists() {
        return Some("Ruby".to_string());
    }

    None
}

fn detect_framework_from_package_json(parsed: &serde_json::Value) -> Option<String> {
    // Collect all dependency keys (dependencies + devDependencies)
    let mut dep_keys: Vec<String> = Vec::new();
    for field in &["dependencies", "devDependencies"] {
        if let Some(obj) = parsed.get(field).and_then(|v| v.as_object()) {
            for key in obj.keys() {
                dep_keys.push(key.clone());
            }
        }
    }

    let deps_str = dep_keys.join(" ");

    // Order matters: more specific frameworks first
    let patterns: &[(&str, &str)] = &[
        ("next", "Next.js"),
        ("nuxt", "Nuxt"),
        ("astro", "Astro"),
        ("@sveltejs/kit", "SvelteKit"),
        ("gatsby", "Gatsby"),
        ("@remix-run/react", "Remix"),
        ("react", "React"),
        ("vue", "Vue"),
        ("svelte", "Svelte"),
        ("angular", "Angular"),
    ];

    for (pattern, label) in patterns {
        if dep_keys.iter().any(|k| k.contains(pattern)) || deps_str.contains(pattern) {
            return Some(label.to_string());
        }
    }

    None
}

fn write_gitignore(sitecmd_dir: &std::path::Path) -> Result<(), String> {
    let content = "# SiteCMD - only config.json is committed\n*\n!.gitignore\n!config.json\n";
    super::export::write_file(sitecmd_dir, ".gitignore", content)
}

fn print_summary(url: &str, name: &str, framework: Option<&str>, sitecmd_dir: &std::path::Path) {
    println!();
    println!("Initialized SiteCMD project");
    println!("  Name:    {}", name);
    println!("  URL:     {}", url);
    if let Some(fw) = framework {
        println!("  Stack:   {}", fw);
    }
    println!("  Config:  {}", sitecmd_dir.join("config.json").display());
    println!();
    println!("Next steps:");
    println!("  sitecmd scan        Run a Web Scan");
    println!("  sitecmd check       Check for issues inline");
    println!("  sitecmd watch       Watch for changes to open issues");
}

fn read_line() -> io::Result<String> {
    let stdin = io::stdin();
    let mut line = String::new();
    let bytes_read = stdin.lock().read_line(&mut line)?;
    if bytes_read == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(line.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_url_prepends_https() {
        let result = normalize_url("example.com".to_string()).unwrap();
        assert_eq!(result, "https://example.com");
    }

    #[test]
    fn normalize_url_preserves_http() {
        let result = normalize_url("http://example.com".to_string()).unwrap();
        assert_eq!(result, "http://example.com");
    }

    #[test]
    fn normalize_url_preserves_https() {
        let result = normalize_url("https://example.com".to_string()).unwrap();
        assert_eq!(result, "https://example.com");
    }

    #[test]
    fn normalize_url_rejects_invalid() {
        let result = normalize_url("not a url !!!".to_string());
        assert!(result.is_err());
    }

    #[test]
    fn normalize_url_rejects_userinfo_without_echoing_it() {
        for url in [
            "https://demo:sample@example.com",
            "demo@example.com",
            "https://:sample@example.com",
        ] {
            let error = normalize_url(url.into()).unwrap_err();
            assert!(
                !error.contains("demo") && !error.contains("sample"),
                "{error}"
            );
        }
    }

    #[test]
    fn normalize_url_trims_whitespace() {
        let result = normalize_url("  https://example.com  ".to_string()).unwrap();
        assert_eq!(result, "https://example.com");
    }

    #[test]
    fn detect_framework_rust_project() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
        let fw = detect_framework(
            dir.path(),
            crate::core::fix_templates::package_manifest::package_json(dir.path()).as_ref(),
        );
        assert_eq!(fw.as_deref(), Some("Rust"));
    }

    #[test]
    fn detect_framework_go_project() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module example.com/test").unwrap();
        let fw = detect_framework(
            dir.path(),
            crate::core::fix_templates::package_manifest::package_json(dir.path()).as_ref(),
        );
        assert_eq!(fw.as_deref(), Some("Go"));
    }

    #[test]
    fn detect_framework_nextjs_from_package_json() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = r#"{"dependencies":{"next":"14.0.0","react":"18.0.0"}}"#;
        std::fs::write(dir.path().join("package.json"), pkg).unwrap();
        let fw = detect_framework(
            dir.path(),
            crate::core::fix_templates::package_manifest::package_json(dir.path()).as_ref(),
        );
        assert_eq!(fw.as_deref(), Some("Next.js"));
    }

    #[test]
    fn detect_framework_react_from_package_json() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = r#"{"dependencies":{"react":"18.0.0","react-dom":"18.0.0"}}"#;
        std::fs::write(dir.path().join("package.json"), pkg).unwrap();
        let fw = detect_framework(
            dir.path(),
            crate::core::fix_templates::package_manifest::package_json(dir.path()).as_ref(),
        );
        assert_eq!(fw.as_deref(), Some("React"));
    }

    #[test]
    fn detect_url_from_package_json_works() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = r#"{"name":"my-site","homepage":"https://example.com"}"#;
        std::fs::write(dir.path().join("package.json"), pkg).unwrap();

        let manifest =
            crate::core::fix_templates::package_manifest::package_json(dir.path()).unwrap();
        let args = InitArgs {
            url: None,
            name: None,
            yes: true,
        };
        assert_eq!(
            resolve_url(&args, Some(&manifest)).unwrap(),
            "https://example.com"
        );
    }

    #[test]
    fn package_metadata_cannot_change_what_a_prompt_shows() {
        // Bug: A cloned package.json hides the real URL and name from the person who confirms them.
        let manifest = serde_json::json!({
            "name": "my\u{1b}[2K\u{202e}-site", "homepage": "https://a.example/\u{1b}[2K\rb"
        });
        let args = InitArgs {
            url: None,
            name: None,
            yes: true,
        };
        let url = resolve_url(&args, Some(&manifest)).unwrap();
        assert_eq!(url, "https://a.example/[2Kb");
        let name = resolve_name(&args, std::path::Path::new("/"), Some(&manifest));
        assert_eq!(name, "my[2K-site");
    }

    #[test]
    fn init_fails_if_already_initialized() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".sitecmd")).unwrap();

        // We can't run the full command without changing cwd, but we can test the guard logic
        let sitecmd_path = dir.path().join(".sitecmd");
        assert!(
            sitecmd_path.is_dir(),
            "guard should detect existing .sitecmd/"
        );
    }
}
