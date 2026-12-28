use super::super::git_reach::{crosses_link, holds_link, WINDOWS_RULES};
use super::*;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct TestRepo {
    path: PathBuf,
    _dir: tempfile::TempDir, // dropped when TestRepo drops, cleaning the dir
}

impl std::ops::Deref for TestRepo {
    type Target = Path;
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

fn make_repo(name: &str) -> TestRepo {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_path_buf();

    // Set HOME and GIT_CONFIG_GLOBAL so the test isn't tainted by the
    // user's git config (e.g. signing keys, custom hooks).
    let isolated = path.join("isolated_home");
    fs::create_dir_all(&isolated).expect("home");
    let env = [
        ("HOME", isolated.to_string_lossy().to_string()),
        ("GIT_CONFIG_GLOBAL", "/dev/null".to_string()),
        ("GIT_CONFIG_SYSTEM", "/dev/null".to_string()),
    ];

    let run = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(&path)
            .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
            .output()
            .expect("git command")
    };

    run(&["init", "-q", "-b", "main"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test User"]);
    run(&["config", "commit.gpgsign", "false"]);

    fs::write(path.join("fixture.txt"), name).expect("write fixture");
    run(&["add", "fixture.txt"]);
    run(&["commit", "-q", "-m", name]);

    TestRepo { path, _dir: dir }
}

#[cfg(unix)]
#[test]
fn hardened_git_ignores_a_planted_fsmonitor_hook() {
    use std::os::unix::fs::PermissionsExt;

    let repo = make_repo("fsmonitor");
    let sentinel = repo.join("fsmonitor-ran.sentinel");
    let hook = repo.join("fsmonitor-hook.sh");
    fs::write(
        &hook,
        format!("#!/bin/sh\ntouch '{}'\nprintf '/'\n", sentinel.display()),
    )
    .expect("write hook");
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).expect("chmod hook");

    // The same isolated environment make_repo used, so the user's own git
    // config never participates; the repository-local config is the vector.
    let isolated_home = repo.join("isolated_home");
    let unhardened = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&*repo)
            .env("HOME", &isolated_home)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("git command");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    unhardened(&["config", "core.fsmonitor", &hook.to_string_lossy()]);

    // Control: the first status writes the fsmonitor index extension, the
    // second consults the hook. If this fails the installed git does not
    // honor hook-style fsmonitor and the test proves nothing.
    unhardened(&["status", "--porcelain"]);
    unhardened(&["status", "--porcelain"]);
    assert!(
        sentinel.exists(),
        "control failed: the installed git did not run the planted core.fsmonitor hook"
    );
    fs::remove_file(&sentinel).expect("reset sentinel");

    assert!(run_git(&repo, &["status", "--porcelain"]).is_some());
    assert!(run_git(&repo, &["log", "-1", "--format=%H"]).is_some());
    assert!(
        checkout_head_and_clean(&repo.to_string_lossy()).is_some(),
        "hardened git must still read the repository"
    );

    assert!(
        !sentinel.exists(),
        "hardened git spawn ran the repository's planted core.fsmonitor hook"
    );
}

#[test]
fn hardened_command_neutralizes_config_and_rebuilds_the_environment() {
    let repo = make_repo("hardened-env");
    let command = hardened_git_command(&repo, &["status", "--porcelain"]).unwrap();
    let args: Vec<String> = command
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let expected_prefix = [
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=",
        "-c",
        "core.sshCommand=",
        "-c",
        "diff.external=",
        "-c",
        "protocol.allow=never",
        "-c",
        "fetch.bundleURI=",
        "-c",
        "credential.helper=",
        "-c",
        "safe.bareRepository=explicit",
        "-c",
        "alias.remote-none=",
        "status",
        "--porcelain",
    ];
    assert_eq!(args, expected_prefix);

    let env: std::collections::BTreeMap<String, Option<String>> = command
        .get_envs()
        .map(|(key, value)| {
            (
                key.to_string_lossy().into_owned(),
                value.map(|value| value.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(env.get("GIT_CONFIG_NOSYSTEM"), Some(&Some("1".to_string())));
    assert_eq!(
        env.get("GIT_CONFIG_GLOBAL"),
        Some(&Some(GIT_NULL_CONFIG_FILE.to_string()))
    );
    assert_eq!(env.get("GIT_TERMINAL_PROMPT"), Some(&Some("0".to_string())));
    assert!(
        env.contains_key("PATH"),
        "PATH must be re-added after env_clear or git cannot be found"
    );
    let allowed: std::collections::BTreeSet<&str> = GIT_INHERITED_ENV
        .iter()
        .copied()
        .chain(GIT_FIXED_ENV.iter().map(|(key, _)| *key))
        .chain(["PATH"])
        .collect();
    for key in env.keys() {
        assert!(
            allowed.contains(key.as_str()),
            "{key} leaked into the git environment"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_program_is_never_looked_up_in_the_checkout() {
    // Bug: An empty or relative folder in PATH started the `git` that the checkout held.
    for (path, expected) in [
        (":.:bin:/opt/bin::/usr/bin:", "/opt/bin:/usr/bin"),
        ("", "/usr/bin:/bin"),
        (".:bin", "/usr/bin:/bin"),
    ] {
        assert_eq!(absolute_folders(path.as_ref()), expected, "{path}");
    }
    let git = git_command(&std::env::temp_dir()).unwrap();
    assert!(git.get_envs().any(|(key, _)| key == "PATH"));
}

#[test]
fn checkout_with_a_configured_filter_never_requests_status() {
    let repo = make_repo("configured-filter");
    assert!(run_git(
        &repo,
        &["config", "--local", "filter.fixture.required", "true"]
    )
    .is_some());
    fs::write(repo.join(".gitattributes"), "fixture.txt filter=fixture\n").unwrap();
    fs::write(repo.join("fixture.txt"), "changed fixture content").unwrap();

    let status_marker = repo.join("status-called");
    let clean = worktree_is_clean(&repo, |dir, args| {
        if args.contains(&"status") {
            fs::write(&status_marker, "").unwrap();
            return Some(String::new());
        }
        run_git(dir, args)
    });
    assert!(!clean);
    assert!(!status_marker.exists());
}

#[test]
fn a_repository_cannot_allow_a_transport() {
    let repo = make_repo("transport");
    let other = make_repo("other");
    assert!(run_git(
        &repo,
        &["config", "--local", "protocol.file.allow", "always"]
    )
    .is_some());
    let list = || hardened_git_command(&repo, &["ls-remote", other.to_str().unwrap()]).unwrap();
    let mut without_allow_list = list();
    without_allow_list.env_remove("GIT_ALLOW_PROTOCOL");
    assert!(bounded_git_stdout(without_allow_list, MAX_GIT_OUTPUT_BYTES).is_some());
    assert!(bounded_git_stdout(list(), MAX_GIT_OUTPUT_BYTES).is_none());
}

#[test]
fn a_planted_bare_repository_is_not_used() {
    // Bug: Committed HEAD, config, objects and refs entries make Git treat a plain folder as a
    // repository, with the config and the index that the commit's author wrote.
    let repo = make_repo("outer");
    let planted = repo.join("planted");
    for folder in ["objects", "refs"] {
        fs::create_dir_all(planted.join(folder)).unwrap();
    }
    fs::write(planted.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(planted.join("config"), "[core]\n\tworktree = ..\n").unwrap();
    let mut without_setting = git_command(&planted).unwrap();
    without_setting.args(["rev-parse", "--git-dir"]);
    let seen = bounded_git_stdout(without_setting, MAX_GIT_OUTPUT_BYTES);
    assert_eq!(seen.as_deref(), Some(&b".\n"[..]));

    assert_eq!(run_git(&planted, &["rev-parse", "--git-dir"]), None);
    assert_eq!(index_paths(&planted), None);
    assert!(hooks_dir(&planted).is_err());
    assert!(index_paths(&repo).is_some());
}

#[test]
fn a_clean_checkout_with_a_submodule_stays_clean() {
    let repo = make_repo("parent");
    let submodule = make_repo("submodule");
    let run = |args: &[&str]| {
        assert!(run_git(&repo, args).is_some(), "git {args:?}");
    };
    // Adding the fixture submodule needs the file transport that every other command is denied.
    let mut add = hardened_git_command(
        &repo,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            submodule.to_str().unwrap(),
            "theme",
        ],
    )
    .unwrap();
    add.env_remove("GIT_ALLOW_PROTOCOL");
    assert!(
        bounded_git_stdout(add, MAX_GIT_OUTPUT_BYTES).is_some(),
        "git submodule add"
    );
    run(&["commit", "-m", "Add the theme"]);

    assert!(checkout_head_and_clean(&repo.to_string_lossy()).unwrap().1);
    fs::write(repo.join("theme/untracked.txt"), "local theme work").unwrap();
    assert!(checkout_head_and_clean(&repo.to_string_lossy()).unwrap().1);

    // A commit inside the submodule moves the commit the parent records, which must read dirty.
    let theme = repo.join("theme");
    assert!(run_git(&theme, &["add", "untracked.txt"]).is_some());
    assert!(run_git(
        &theme,
        &[
            "-c",
            "user.name=SiteCMD Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "Move the theme",
        ],
    )
    .is_some());
    assert!(!checkout_head_and_clean(&repo.to_string_lossy()).unwrap().1);
}

#[test]
fn untracked_source_is_dirty_when_status_hides_untracked() {
    let repo = make_repo("hidden-untracked");
    let path = repo.to_string_lossy();
    assert!(run_git(
        &repo,
        &["config", "--local", "status.showUntrackedFiles", "no"]
    )
    .is_some());
    let capture = || super::super::code_provenance::CodeCheckoutProvenance::capture(&path);
    assert_eq!(capture().tree_clean, Some(true));

    fs::write(repo.join("untracked.js"), "export const fixture = true;\n").unwrap();
    assert_eq!(capture().tree_clean, Some(false));
}

#[test]
fn checkout_provenance_names_a_merge_head() {
    let path = make_repo("merge-head");
    let run = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&*path)
            .output()
            .expect("git command");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&["checkout", "-q", "-b", "feature"]);
    fs::write(path.join("feature.txt"), "feature\n").expect("feature file");
    run(&["add", "feature.txt"]);
    run(&["commit", "-q", "-m", "feature"]);
    run(&["checkout", "-q", "main"]);
    fs::write(path.join("main.txt"), "main\n").expect("main file");
    run(&["add", "main.txt"]);
    run(&["commit", "-q", "-m", "main"]);
    run(&["merge", "--no-ff", "-q", "feature", "-m", "merge"]);

    let expected = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&*path)
        .output()
        .expect("head")
        .stdout;
    let expected = String::from_utf8(expected)
        .expect("utf8 head")
        .trim()
        .to_string();
    let (head, clean) = checkout_head_and_clean(&path.to_string_lossy()).expect("checkout");

    assert_eq!(head, expected);
    assert!(clean);
    assert_ne!(
        run_git(&path, &["log", "-1", "--no-merges", "--format=%H"])
            .expect("non-merge history")
            .trim(),
        head
    );
}

#[test]
fn run_git_command_captures_stderr_and_the_exit_status() {
    let temp = tempfile::tempdir().expect("tempdir");
    let run = super::run_git_command(
        temp.path(),
        &["rev-parse", "HEAD"],
        std::time::Duration::from_secs(5),
    )
    .expect("git ran");
    assert!(!run.ok());
    assert!(
        run.stderr.contains("not a git repository"),
        "{}",
        run.stderr
    );
}

#[test]
fn run_git_command_returns_stdout_on_success() {
    let temp = tempfile::tempdir().expect("tempdir");
    super::run_git_command(
        temp.path(),
        &["init", "-q"],
        std::time::Duration::from_secs(5),
    )
    .expect("init");
    let run = super::run_git_command(
        temp.path(),
        &["rev-parse", "--is-inside-work-tree"],
        std::time::Duration::from_secs(5),
    )
    .expect("ran");
    assert!(run.ok());
    assert_eq!(run.stdout.trim(), "true");
}

#[test]
fn the_index_of_a_checkout_that_another_user_owns_is_readable() {
    // Bug: In a container, Git refuses the mounted checkout and every ignore rule hides its files.
    let root = tempfile::tempdir().unwrap();
    for args in [&["init", "--quiet"][..], &["add", "tracked.ts"]] {
        std::fs::write(root.path().join("tracked.ts"), "x").unwrap();
        let git = std::process::Command::new("git")
            .current_dir(root.path())
            .args(args)
            .status();
        assert!(git.unwrap().success());
    }
    let output = |mut command: Command| {
        // Git's own tests use this variable to stand in for another owner.
        command.env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1");
        command.output().unwrap()
    };
    assert!(
        !output(hardened_git_command(root.path(), &["ls-files"]).unwrap())
            .status
            .success()
    );
    assert_eq!(
        output(index_command(root.path()).unwrap()).stdout,
        b"tracked.ts\0"
    );
}

#[test]
fn a_folded_path_ignores_where_a_word_ends() {
    // Bug: Lowercasing a whole word ends it in another sigma, so an ignore rule could hide a tracked
    // file whose index spelling differs in case only.
    assert_eq!(
        folded_path("D\u{3a3}/a".as_bytes()),
        folded_path("d\u{3c3}/A".as_bytes())
    );
}

#[test]
fn a_checkout_that_names_a_network_path_starts_no_git() {
    // Bug: An archive's .git named a server's share, and Windows signed in to it when an audit
    // started Git.
    let safe = [
        (
            "config",
            "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = //server/share/a.git\n",
        ),
        ("config", "[include]\n\tpath = ../../shared.cfg\n"),
        (
            "config",
            "[url \"https://a.example/\"]\n\tinsteadOf = //fs/a\n",
        ),
        ("config", "[include]\n\tpath = ~/no-such-file.cfg\n"),
        ("config", "[user]\n\tname = J\u{fffd}\n"),
        ("config", "[blame]\n\tignoreRevsFile = :(optional).revs\n"),
        (
            "objects/info/alternates",
            "# //server\n../../other/objects\n",
        ),
    ];
    let network = [
        ("config", "[include]\n\tpath = //server/share/x\n"),
        ("config", "[include] path = \"\\\\\\\\server\\\\share\"\n"),
        (
            "config",
            "[includeIf \"gitdir:a=b\"]\n\tpath=/\\\n/server/share\n",
        ),
        ("config", "[core]\n\tworktree = \"/\"/server/share\n"),
        ("config", "[include]\n\tpath = ../nested.cfg\n"),
        ("config.worktree", "[core]\n\tworktree = //server/share\n"),
        ("commondir", "//server/share\n"),
        ("objects/info/alternates", "\\\\server\\share\n"),
        // Git decodes the quoted line to //server/share.
        ("objects/info/alternates", "\"\\057\\057server/share\"\n"),
        // The key isn't a URL, whatever stands before the first equals sign.
        (
            "config",
            "[includeIf \"gitdir:url=x\"] path = //server/share/x\n",
        ),
        // A comment doesn't continue on the next line, and neither does an escaped backslash.
        ("config", "; url = \\\n[include] path = //server/share/x\n"),
        ("config", "[include]\n\tx = a\\\\\n\tpath = ../nested.cfg\n"),
        // Forms that Git resolves to a network path, or to a place that only Git knows.
        ("config", "[include]\n\tpath = %(prefix)///server/share\n"),
        ("config", "[include]\n\tpath = %(prefix)/x.cfg\n"),
        ("config", "[include]\n\tpath = ~someone/x.cfg\n"),
        ("config", "[core]\n\texcludesFile = :(optional)//server/x\n"),
        (
            "config",
            "[extensions]\n\trefStorage = files:////server/x\n",
        ),
        (
            "config",
            "[core]\n\tworktree = \"\\\\??\\\\UNC\\\\server\"\n",
        ),
        ("config", "[core\n"),
        ("config", "[include]\n\tpath = .\n"),
        // Not UTF-8 once written, so only Git knows the name.
        ("config", "[include]\n\tpath = \u{fffd}/x.cfg\n"),
        ("config", "[core]\n\thooksPath = \u{fffd}\n"),
        ("config", "[core]\n\thooksPath = %(prefix)/x\n"),
        ("config", "[include]\n\tpath = config\n"),
    ];
    let mut wrong = Vec::new();
    for (cases, expected) in [(&safe[..], false), (&network[..], true)] {
        for (file, text) in cases {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join(".git").join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::create_dir_all(root.path().join("app")).unwrap();
            fs::write(
                root.path().join("nested.cfg"),
                "[include]\npath = //server/x\n",
            )
            .unwrap();
            fs::write(path, text).unwrap();
            let start = root.path().join("app");
            if git_command(&start).is_none() != expected {
                wrong.push((file, text));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_included_file_in_the_home_folder_is_checked() {
    // Bug: `~` was read as a folder name, so a file there could name a network path.
    let home = PathBuf::from(std::env::var_os("HOME").unwrap());
    let folder = crate::test_home::tempdir();
    let included = folder.path().join("x.cfg");
    let path = included.strip_prefix(home.canonicalize().unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(".git")).unwrap();
    let config = format!("[include]\n\tpath = \"~/{}\"\n", path.display());
    fs::write(root.path().join(".git/config"), config).unwrap();
    for (text, expected) in [
        ("[a]\n", false),
        ("[core]\n\tworktree = //server/x\n", true),
    ] {
        fs::write(&included, text).unwrap();
        assert_eq!(git_command(root.path()).is_none(), expected, "{text}");
    }
}

#[test]
fn a_git_file_that_names_a_network_path_starts_no_git() {
    for (text, expected) in [
        ("gitdir: //server/share/x\n", true),
        ("gitdir: \\\\server\\share\\x\n", true),
        ("gitdir: ../real\n", false),
        // Too long to read whole.
        (&format!("gitdir: ../real\n{}", "\n".repeat(1 << 20)), true),
    ] {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".git"), text).unwrap();
        let refused = git_command(root.path()).is_none();
        assert_eq!(refused, expected, "{}", text.trim());
    }
}

#[cfg(unix)]
#[test]
fn a_link_inside_the_git_folder_is_found() {
    // Bug: The search stopped at the fourth level, but a branch name can go deeper.
    let root = tempfile::tempdir().unwrap();
    for folder in ["lfs/objects", "refs/heads/lfs/a/b/c"] {
        assert!(!holds_link(root.path()));
        let folder = root.path().join(folder);
        fs::create_dir_all(&folder).unwrap();
        std::os::unix::fs::symlink("//server/share", folder.join("main")).unwrap();
    }
    assert!(holds_link(root.path()));
}

#[cfg(unix)]
#[test]
fn a_link_on_the_way_to_a_file_is_found() {
    // Bug: Only the last part of an included path was checked, so a linked folder led to a server.
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("linked/project");
    fs::create_dir_all(root.path().join("real/project/folder")).unwrap();
    std::os::unix::fs::symlink("real", root.path().join("linked")).unwrap();
    std::os::unix::fs::symlink("folder", project.join("away")).unwrap();
    assert!(crosses_link(&project, &project.join("../project/away/x")));
    assert!(!crosses_link(&project, &project.join("folder/x")));
}

#[cfg(unix)]
#[test]
fn a_link_that_git_would_follow_starts_no_git_on_windows() {
    // Bug: A setting was looked up from its own file's folder, but Git reads most of them from the
    // checkout's top folder. A folder of shared objects wasn't searched for links.
    let link = std::os::unix::fs::symlink::<&str, PathBuf>;
    let mut wrong = Vec::new();
    for (name, file, text) in [
        ("top folder", "config", "[core]\n\texcludesFile = away/x\n"),
        ("git folder", "config", "[core]\n\tworktree = ../away\n"),
        (
            "optional",
            "config",
            "[core]\n\texcludesFile = :(optional)away/x\n",
        ),
        ("include", "config", "[include]\n\tpath = ../away/x\n"),
        ("common folder", "commondir", "../away\n"),
        (
            "shared objects",
            "objects/info/alternates",
            "../../shared\n",
        ),
        ("no link", "config", "[core]\n\texcludesFile = shared/x\n"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let top = root.path().join("top");
        for folder in ["top/.git/objects/info", "top/shared/pack", "elsewhere"] {
            fs::create_dir_all(root.path().join(folder)).unwrap();
        }
        link("../elsewhere", top.join("away")).unwrap();
        link("../../elsewhere", top.join("shared/pack/x")).unwrap();
        fs::write(top.join(".git").join(file), text).unwrap();
        for windows in [false, true] {
            WINDOWS_RULES.set(windows);
            if git_command(&top).is_none() != (windows && name != "no link") {
                wrong.push((name, windows));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[test]
fn a_folder_name_is_read_as_git_reads_it() {
    // Bug: Spaces were cut from the name, so another folder than the one Git opens was checked.
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join(" x");
    fs::create_dir(&folder).unwrap();
    for (pointer, common, expected) in [
        (&b"gitdir:  x\n"[..], "", false),
        (b"gitdir:  x\n", "//server/share\n", true),
        (b"gitdir: \xff\n", "", true),
        (b"gitdir:\tx\n", "", true),
    ] {
        fs::write(root.path().join(".git"), pointer).unwrap();
        fs::write(folder.join("commondir"), common).unwrap();
        let refused = git_command(root.path()).is_none();
        assert_eq!(refused, expected, "{}", pointer.escape_ascii());
    }
    fs::remove_file(root.path().join(".git")).unwrap();
    fs::create_dir_all(root.path().join(".git/ shared")).unwrap();
    fs::write(root.path().join(".git/commondir"), " shared\n").unwrap();
    fs::write(
        root.path().join(".git/ shared/config"),
        "[include]\npath = //server/x\n",
    )
    .unwrap();
    assert!(git_command(root.path()).is_none());
}

#[test]
fn a_nested_repository_that_names_a_network_path_is_found() {
    // Bug: git status opens each repository below the checkout, and only the top one was checked.
    let root = tempfile::tempdir().unwrap();
    let nested = root.path().join("vendor/lfs/x");
    fs::create_dir_all(root.path().join(".git")).unwrap();
    fs::create_dir_all(&nested).unwrap();
    // The checkout's own entry is checked before every command.
    fs::write(root.path().join(".git/commondir"), "//server/share\n").unwrap();
    for (text, expected) in [("gitdir: ../real\n", false), ("gitdir: //server/x\n", true)] {
        fs::write(nested.join(".git"), text).unwrap();
        assert_eq!(nested_repository_leads_to_network(root.path()), expected);
    }
}
