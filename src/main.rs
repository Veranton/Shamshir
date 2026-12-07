use shamshir::{
    api::{self, ServerConfig},
    collector,
    model::{ModelProvider, OpenAiCompatible},
};
use std::{env, error::Error, io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("shamshir: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [command] if command == "collect" => {
            let snapshot = collector::collect().await?;
            println!("{}", serde_json::to_string_pretty(&snapshot)?);
        }
        [command] if command == "model-check" => {
            let model =
                configured_model()?.ok_or("set SHAMSHIR_MODEL to enable the model check")?;
            model
                .summarize(&[])
                .await
                .map_err(|error| format!("model check failed: {error:?}"))?;
            println!("Model responded successfully: {}", model.model_name());
        }
        [command] if command == "serve" => {
            let addr: SocketAddr = env_setting("SHAMSHIR_BIND", "127.0.0.1:7070")?.parse()?;
            if !addr.ip().is_loopback() {
                return Err("SHAMSHIR_BIND must use a loopback address".into());
            }
            let api_token = env::var("SHAMSHIR_API_TOKEN")
                .map_err(|_| "set SHAMSHIR_API_TOKEN before starting the API")?;
            let model = configured_model()?.map(|model| Arc::new(model) as Arc<dyn ModelProvider>);
            let data_dir = env::var_os("SHAMSHIR_DATA_DIR")
                .map_or_else(|| PathBuf::from("shamshir-data"), PathBuf::from);
            let listener = TcpListener::bind(addr).await?;
            eprintln!("shamshir API bound to {}", listener.local_addr()?);
            api::serve(
                listener,
                ServerConfig {
                    api_token,
                    data_dir,
                    model,
                },
                shutdown_signal(),
            )
            .await?;
        }
        [] => print_help(),
        [flag] if flag == "-h" || flag == "--help" => print_help(),
        _ => return Err("usage: shamshir <collect|serve|model-check>".into()),
    }
    Ok(())
}

fn configured_model() -> Result<Option<OpenAiCompatible>, Box<dyn Error>> {
    let Some(model) = optional_env("SHAMSHIR_MODEL")? else {
        return Ok(None);
    };
    let provider = env_setting("SHAMSHIR_MODEL_PROVIDER", "ollama")?;
    let default_url = match provider.as_str() {
        "ollama" => "http://127.0.0.1:11434/v1",
        "omlx" => "http://127.0.0.1:8000/v1",
        "llama.cpp" => "http://127.0.0.1:8080/v1",
        "openai-compatible" => "",
        _ => {
            return Err(
                "SHAMSHIR_MODEL_PROVIDER must be ollama, omlx, llama.cpp, or openai-compatible"
                    .into(),
            );
        }
    };
    let base_url = env_setting("SHAMSHIR_MODEL_URL", default_url)?;
    if base_url.is_empty() {
        return Err("set SHAMSHIR_MODEL_URL for openai-compatible mode".into());
    }
    let timeout: u64 = env_setting("SHAMSHIR_MODEL_TIMEOUT_SECS", "90")?.parse()?;
    if timeout == 0 {
        return Err("SHAMSHIR_MODEL_TIMEOUT_SECS must be positive".into());
    }
    let max_tokens = env_setting("SHAMSHIR_MODEL_MAX_TOKENS", "1024")?.parse()?;
    let token = optional_env("SHAMSHIR_MODEL_TOKEN")?;
    Ok(Some(
        OpenAiCompatible::new(&base_url, model, token, Duration::from_secs(timeout))?
            .with_max_tokens(max_tokens)?,
    ))
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).expect("could not install SIGTERM handler");
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            if let Err(error) = result {
                eprintln!("could not listen for Ctrl-C: {error}");
            }
        }
        _ = terminate.recv() => {}
    }
}

fn optional_env(name: &str) -> io::Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name}: {error}"),
        )),
    }
}

fn env_setting(name: &str, default: &str) -> io::Result<String> {
    Ok(optional_env(name)?.unwrap_or_else(|| default.into()))
}

fn print_help() {
    println!(
        "Usage: shamshir <collect|serve|model-check>\n\n  collect  Write a Linux evidence snapshot to stdout\n  serve        Start the local assessment API\n  model-check  Verify inference with the configured model"
    );
}
