use std::{fmt, path::PathBuf};

use clap::{Args, ValueEnum};
use eyre::{Result, eyre};
use rolling_file::{BasicRollingFileAppender, RollingConditionBasic};
use tracing::info;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{
    EnvFilter, Layer, fmt as tracing_fmt, layer::SubscriberExt, util::SubscriberInitExt,
};
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum LogFormat {
    #[default]
    Terminal,
    Json,
}
impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Terminal => "terminal",
            Self::Json => "json",
        })
    }
}
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum ColorMode {
    Always,
    #[default]
    Auto,
    Never,
}
impl ColorMode {
    fn use_color(self) -> bool {
        match self {
            Self::Always => true,
            Self::Auto => std::io::IsTerminal::is_terminal(&std::io::stdout()),
            Self::Never => false,
        }
    }
}
#[derive(Debug, Clone, Args)]
pub struct LogArgs {
    #[arg(long = "log.stdout-filter", env = "STATELESS_LOG_STDOUT", default_value = "info")]
    pub log_stdout_filter: String,
    #[arg(
        long = "log.stdout-format",
        env = "STATELESS_LOG_STDOUT_FORMAT",
        default_value = "terminal"
    )]
    pub log_stdout_format: LogFormat,
    #[arg(long = "log.color", env = "STATELESS_LOG_COLOR", default_value = "auto")]
    pub log_color: ColorMode,
    #[arg(long = "log.file-directory", env = "STATELESS_LOG_FILE_DIRECTORY")]
    pub log_file_directory: Option<PathBuf>,
    #[arg(
        long = "log.file-name",
        env = "STATELESS_LOG_FILE_NAME",
        default_value = "stateless-validator.log"
    )]
    pub log_file_name: String,
    #[arg(long = "log.file-filter", env = "STATELESS_LOG_FILE", default_value = "debug")]
    pub log_file_filter: String,
    #[arg(long = "log.file-format", env = "STATELESS_LOG_FILE_FORMAT", default_value = "terminal")]
    pub log_file_format: LogFormat,
    #[arg(long = "log.file-max-size", env = "STATELESS_LOG_FILE_MAX_SIZE", default_value_t = 200)]
    pub log_file_max_size: u64,
    #[arg(long = "log.file-max-files", env = "STATELESS_LOG_FILE_MAX_FILES", default_value_t = 5)]
    pub log_file_max_files: usize,
}
fn build_env_filter(filter: &str) -> Result<EnvFilter> {
    let mut env = EnvFilter::new("warn");
    for crate_name in
        ["stateless_core", "stateless_validator", "stateless_common", "debug_trace_server"]
    {
        env = env.add_directive(format!("{crate_name}={filter}").parse()?);
    }
    Ok(env)
}
fn fmt_layer<S, W>(
    format: LogFormat,
    ansi: bool,
    writer: W,
    filter: EnvFilter,
) -> Box<dyn Layer<S> + Send + Sync>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    W: for<'writer> tracing_fmt::MakeWriter<'writer> + Send + Sync + 'static,
{
    match format {
        LogFormat::Terminal => {
            tracing_fmt::layer().with_ansi(ansi).with_writer(writer).with_filter(filter).boxed()
        }
        LogFormat::Json => tracing_fmt::layer()
            .json()
            .with_ansi(false)
            .with_writer(writer)
            .with_filter(filter)
            .boxed(),
    }
}
impl LogArgs {
    pub fn init_tracing(&self) -> Result<Option<WorkerGuard>> {
        let ansi =
            matches!(self.log_stdout_format, LogFormat::Terminal) && self.log_color.use_color();
        let stdout_l = fmt_layer(
            self.log_stdout_format,
            ansi,
            std::io::stdout,
            build_env_filter(&self.log_stdout_filter)?,
        );
        let (file_l, guard) = if let Some(ref dir) = self.log_file_directory {
            std::fs::create_dir_all(dir)
                .map_err(|e| eyre!("Failed to create log directory {}: {e}", dir.display()))?;
            let cond = RollingConditionBasic::new().max_size(self.log_file_max_size * 1024 * 1024);
            let app = BasicRollingFileAppender::new(
                dir.join(&self.log_file_name),
                cond,
                self.log_file_max_files,
            )
            .map_err(|e| eyre!("Failed to create rolling file appender: {e}"))?;
            let (nb, g) = tracing_appender::non_blocking(app);
            (
                Some(fmt_layer(
                    self.log_file_format,
                    false,
                    nb,
                    build_env_filter(&self.log_file_filter)?,
                )),
                Some(g),
            )
        } else {
            (None, None)
        };
        tracing_subscriber::registry().with(stdout_l).with(file_l).init();
        info!(stdout_filter = %self.log_stdout_filter, stdout_format = %self.log_stdout_format, file_directory = ?self.log_file_directory, "Logging initialized");
        Ok(guard)
    }
}
