//! `victory`: the command-line front end.
//!
//! Every command reads the user's own files and writes only to stdout or to
//! the user's cache directory (outside the repository).

#[cfg(target_arch = "x86_64")]
mod census;
mod inspect;
#[cfg(all(windows, feature = "diagnostics"))]
mod replay;
#[cfg(target_arch = "x86_64")]
mod run;
mod shader;
#[cfg(target_arch = "x86_64")]
mod title;
mod translate;
#[cfg(windows)]
mod warm;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "victory",
    version,
    about = "Run an Xbox Series title natively on Windows"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Summarise one PE image: headers, sections, imports, TLS, build id.
    Inspect {
        file: PathBuf,
        /// List every imported function.
        #[arg(long)]
        imports: bool,
        /// List every exported function.
        #[arg(long)]
        exports: bool,
        /// List the TEB accesses (`gs:[...]`) in the code, by kind and
        /// offset: what the macOS loader patches, and the forms it cannot.
        #[arg(long)]
        teb: bool,
    },
    /// Aggregate the imports of every PE image under the given paths and
    /// show which ones our runtime covers. Defaults to the configured
    /// game and test-title directories.
    Census {
        paths: Vec<PathBuf>,
        /// Do not count host pass-through as covered.
        #[arg(long)]
        strict: bool,
        /// List every missing `dll!function`, most used first.
        #[arg(long)]
        missing: bool,
        /// Only this executable's dependency chain: it and the DLLs of the
        /// paths `run` would map for it (it may be anywhere).
        #[arg(long, value_name = "EXE")]
        from: Option<PathBuf>,
        /// DLLs our runtime serves to take from the folder all the same
        /// (`msvcp140.dll,concrt140.dll`), as `run --prefer` does.
        #[arg(long, value_name = "DLL", value_delimiter = ',')]
        prefer: Vec<String>,
        /// With `--from`: serve Microsoft's C++ runtime DLLs (msvcp140.dll
        /// and its satellites) from VIctory even when the folder ships
        /// them; without it they are preferred, as `run` does.
        #[arg(long)]
        own_runtime: bool,
    },
    /// List the `dll!export` pairs an import library describes.
    LibExports {
        lib: PathBuf,
        /// List every export, not just per-DLL counts.
        #[arg(long)]
        list: bool,
    },
    /// Find shader containers in files or directories (also inside engine
    /// archives, if uncompressed) and report their layout.
    ShaderInfo {
        paths: Vec<PathBuf>,
        /// Print one line per container found and show why paths were skipped.
        #[arg(short, long)]
        verbose: bool,
        /// Also list the decoded native instructions (implies --verbose).
        #[arg(long)]
        disasm: bool,
    },
    /// Run every shader found (containers, SGD5 files) through the
    /// translator and report what it cannot handle yet.
    ///
    /// VICTORY_HOST_WAVE overrides the host wave width, including with --warm.
    /// VICTORY_HOST_MAX_WAVE is a compatibility alias. When both values are
    /// valid, VICTORY_HOST_WAVE takes precedence. Zero means unknown width.
    /// For ordinary translation, VICTORY_HOST_RDNA=1 selects RDNA float settings.
    Translate {
        paths: Vec<PathBuf>,
        /// Check emitted DXIL with dxil.dll's validator (`VICTORY_DXIL`,
        /// else the newest Windows SDK's).
        #[arg(long)]
        validate: bool,
        /// Also create a host D3D12 pipeline for each emitted shader.
        #[arg(long)]
        pipelines: bool,
        /// Print one line per program and outcome.
        #[arg(long)]
        list: bool,
        /// Worker threads (default: every logical core).
        #[arg(long)]
        jobs: Option<usize>,
        /// Warm the run's shader cache: a file of shader hashes (the 16
        /// hex digits a run's log names a shader by, anywhere in a line);
        /// the containers with those hashes are translated into the
        /// cache and nothing else is done. Set `VICTORY_HOST_WAVE` and
        /// `VICTORY_VIEW_LIMIT` to what the run's log says of the host.
        #[arg(long)]
        warm: Option<PathBuf>,
    },
    /// Translate every shader found (as `translate` finds them) into the
    /// shader cache, so that no run has to: a few minutes, once per version
    /// of the translator. Translations an earlier build of the same version
    /// cached are made again, and those that came out different counted.
    /// In diagnostics builds, VICTORY_LOG=debug shows skipped paths.
    Shaders {
        paths: Vec<PathBuf>,
        /// Worker threads (default: every logical core).
        #[arg(long)]
        jobs: Option<usize>,
        /// Also write every shader that does not translate to this file,
        /// one line each: hash, where it was found, why.
        #[arg(long)]
        list: Option<PathBuf>,
    },
    /// Make the host pipelines of every pipeline the title ever created
    /// (runs with `VICTORY_PIPELINE_BOOK=1` write them down), so that the
    /// driver's cache on disk has them before a run needs one: once per change
    /// of the translator or the driver. Goes on where it was stopped.
    #[cfg(windows)]
    Warm {
        /// Processes at once (default: two thirds of the logical cores).
        #[arg(long)]
        jobs: Option<usize>,
        /// At most this many pipelines.
        #[arg(long)]
        limit: Option<usize>,
        /// Those made before too.
        #[arg(long)]
        again: bool,
        /// Only the pipelines earlier runs drew with.
        #[arg(long)]
        used: bool,
        /// (What the processes it starts are given.)
        #[arg(long, hide = true)]
        these: Option<String>,
    },
    /// Prepare, map and bind a title executable; with --execute, run it.
    Run {
        exe: PathBuf,
        /// What unimplemented imports do when called.
        #[arg(long, value_enum, default_value_t = Unimplemented::Trap)]
        unimplemented: Unimplemented,
        /// Disable host pass-through (everything must be implemented by us).
        #[arg(long)]
        strict: bool,
        /// Actually start the title. Without it, stop after binding.
        #[arg(long)]
        execute: bool,
        /// The console model the title sees (device type, memory).
        #[arg(long, value_enum, default_value_t = Console::SeriesX)]
        console: Console,
        /// DLLs our runtime serves to map from the title's folder all the
        /// same, binding their importers to them first (a package that
        /// ships Microsoft's C++ runtime: `msvcp140.dll,concrt140.dll`).
        #[cfg(not(windows))]
        #[arg(long, value_name = "DLL", value_delimiter = ',')]
        prefer: Vec<String>,
        /// Serve Microsoft's C++ runtime DLLs (msvcp140.dll and its
        /// satellites) from VIctory even when the folder ships them;
        /// without it those in the folder are mapped from it, as if named
        /// in `--prefer`.
        #[cfg(not(windows))]
        #[arg(long)]
        own_runtime: bool,
        /// Arguments for the title, after `--` (it reads the whole command
        /// line; a title that relaunches itself passes some).
        #[arg(last = true)]
        title_args: Vec<String>,
    },
    /// Run a captured frame's GPU work again (diagnostics builds; see
    /// docs/replay.md).
    #[cfg(all(windows, feature = "diagnostics"))]
    Replay(replay::Replay),
    /// Show the resolved configuration and check it.
    Config,
}

#[derive(Clone, Copy, ValueEnum)]
enum Unimplemented {
    Trap,
    Zero,
}

#[derive(Clone, Copy, ValueEnum)]
enum Console {
    SeriesX,
    SeriesS,
}

fn main() -> Result<()> {
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    relaunch_with_avx();
    victory_core::logging::init("info");
    // The audio recorder `run` starts for `VICTORY_AUDIO_CAPTURE`.
    #[cfg(all(windows, feature = "diagnostics"))]
    if victory_hle::modules::audio::capture::child() {
        return Ok(());
    }
    let cli = Cli::parse();
    match cli.command {
        Command::Inspect {
            file,
            imports,
            exports,
            teb,
        } => inspect::run(&file, imports, exports, teb),
        #[cfg(target_arch = "x86_64")]
        Command::Census {
            paths,
            strict,
            missing,
            from,
            prefer,
            own_runtime,
        } => census::run(paths, strict, missing, from, &prefer, own_runtime),
        #[cfg(not(target_arch = "x86_64"))]
        Command::Census { .. } => runtime_only(),
        Command::LibExports { lib, list } => inspect::lib_exports(&lib, list),
        Command::ShaderInfo {
            paths,
            verbose,
            disasm,
        } => shader::run(paths, verbose || disasm, disasm),
        Command::Translate {
            paths,
            validate,
            pipelines,
            list,
            jobs,
            warm,
        } => {
            // `VICTORY_VIEW_LIMIT=<null slot>`: translate as on a host whose view heap is capped
            if let Some(n) = std::env::var("VICTORY_VIEW_LIMIT").ok().and_then(|v| v.parse().ok()) {
                victory_shader::emit::set_view_heap_limit(n);
            }
            let wave = translate::host_wave::select(
                std::env::var("VICTORY_HOST_WAVE").ok().as_deref(),
                std::env::var("VICTORY_HOST_MAX_WAVE").ok().as_deref(),
                |message| eprintln!("{message}"),
            );
            if let Some(file) = warm {
                #[cfg(target_arch = "x86_64")]
                return translate::warm(paths, &file, jobs, wave);
                #[cfg(not(target_arch = "x86_64"))]
                return {
                    let _ = file;
                    runtime_only()
                };
            }
            translate::run(paths, validate, pipelines, list, jobs, wave)
        }
        #[cfg(target_arch = "x86_64")]
        Command::Shaders { paths, jobs, list } => translate::precompile(paths, jobs, list),
        #[cfg(not(target_arch = "x86_64"))]
        Command::Shaders { .. } => runtime_only(),
        #[cfg(windows)]
        Command::Warm { jobs, limit, again, used, these } => warm::run(jobs, limit, again, used, these),
        #[cfg(target_arch = "x86_64")]
        Command::Run {
            exe,
            unimplemented,
            strict,
            execute,
            console,
            #[cfg(not(windows))]
            prefer,
            #[cfg(not(windows))]
            own_runtime,
            title_args,
        } => {
            victory_hle::runtime::set_title_args(title_args);
            #[cfg(not(windows))]
            return run::run(
                &exe,
                unimplemented,
                strict,
                execute,
                console,
                &prefer,
                own_runtime,
            );
            #[cfg(windows)]
            run::run(&exe, unimplemented, strict, execute, console)
        }
        #[cfg(not(target_arch = "x86_64"))]
        Command::Run { .. } => runtime_only(),
        #[cfg(all(windows, feature = "diagnostics"))]
        Command::Replay(options) => replay::run(options),
        Command::Config => show_config(),
    }
}

/// Rosetta 2 runs AVX2 but reports it (CPUID) only with this variable in the
/// environment (docs/macos.md), and the title and our own AVX2 paths look
/// there: this program is re-run with it set when it is not.
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
fn relaunch_with_avx() {
    use std::os::unix::process::CommandExt;
    const VAR: &str = "ROSETTA_ADVERTISE_AVX";
    if std::env::var_os(VAR).is_some_and(|v| v == "1") {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let error = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .env(VAR, "1")
        .exec();
    eprintln!("victory: could not re-run with {VAR}=1 ({error}); AVX2 may be hidden");
}

/// What the commands of the runtime (the loader, the HLE and the GPU side,
/// which run the title's x86-64 code) say in a build for another processor:
/// on Apple silicon the tools are native and the runtime is the x86-64 build,
/// which runs under Rosetta 2 (docs/macos.md).
#[cfg(not(target_arch = "x86_64"))]
fn runtime_only() -> Result<()> {
    anyhow::bail!(
        "this command is part of the runtime, which is built for x86-64: use the \
         x86_64-apple-darwin build (it runs under Rosetta 2; docs/macos.md)"
    )
}

fn show_config() -> Result<()> {
    let cfg = victory_core::Config::load()?;
    let status = |p: &Option<PathBuf>| match p {
        Some(p) if p.exists() => format!("{}", p.display()),
        Some(p) => format!("{}  (does not exist)", p.display()),
        None => "(not set)".to_owned(),
    };
    println!(
        "config file : {}",
        cfg.source
            .as_ref()
            .map_or("(none)".into(), |p| p.display().to_string())
    );
    println!("game_dir    : {}", status(&cfg.game_dir));
    println!("cache_dir   : {}", cfg.cache_dir.display());
    println!("data_dir    : {}", cfg.data_dir.display());
    #[cfg(target_arch = "x86_64")]
    println!(
        "cpu         : avx2 {}",
        if std::arch::is_x86_feature_detected!("avx2") {
            "yes"
        } else {
            "no"
        }
    );
    #[cfg(not(target_arch = "x86_64"))]
    println!("cpu         : {} (the tools build)", std::env::consts::ARCH);
    #[cfg(all(unix, target_arch = "x86_64"))]
    {
        let free = victory_platform::low::free_ranges();
        match free.first() {
            None => println!("low memory  : none free below 4 GiB"),
            Some(lowest) => {
                let total: usize = free.iter().map(|r| r.len).sum();
                println!(
                    "low memory  : {:.2} GiB free below 4 GiB in {} ranges, lowest {:#x}",
                    total as f64 / (1u64 << 30) as f64,
                    free.len(),
                    lowest.start
                );
            }
        }
    }
    #[cfg(not(all(unix, target_arch = "x86_64")))]
    println!("low memory  : n/a");
    #[cfg(unix)]
    {
        use victory_platform::system::System;
        let (total, available) = victory_platform::Host::physical_memory();
        let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
        println!(
            "memory      : {:.1} GiB, {:.1} GiB available, {} processors",
            gib(total),
            gib(available),
            victory_platform::Host::logical_processors()
        );
    }
    #[cfg(not(unix))]
    println!("memory      : n/a");
    for t in &cfg.test_titles {
        println!("test_title  : {}", status(&Some(t.clone())));
    }
    for p in cfg
        .game_dir
        .iter()
        .chain(&cfg.test_titles)
        .chain([&cfg.cache_dir, &cfg.data_dir])
    {
        if let Err(e) = victory_core::ensure_outside_repo(p) {
            println!("POLICY VIOLATION: {e}");
        }
    }
    Ok(())
}

/// Paths given on the command line, or the configured game + test titles.
pub(crate) fn default_paths(paths: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    if !paths.is_empty() {
        return Ok(paths);
    }
    let cfg = victory_core::Config::load()?;
    let all: Vec<PathBuf> = cfg.game_dir.into_iter().chain(cfg.test_titles).collect();
    anyhow::ensure!(
        !all.is_empty(),
        "no paths given and none configured (see victory.example.toml)"
    );
    Ok(all)
}
