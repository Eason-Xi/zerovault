mod cli;
mod client;
mod commands;
mod session;
mod store;

use anyhow::Result;
use clap::Parser;

use cli::{Cli, Commands, EnvSubcommand};
use store::{resolve_data_dir, LocalStore};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = resolve_data_dir()?;
    let mut store = LocalStore::open(&data_dir)?;

    match cli.command {
        Commands::Init(args) => commands::auth::cmd_init(&store, args, cli.allow_insecure_http),
        Commands::Register(args) => {
            commands::auth::cmd_register(&mut store, &data_dir, args, cli.allow_insecure_http).await
        }
        Commands::Login(args) => {
            commands::auth::cmd_login(&mut store, &data_dir, args, cli.allow_insecure_http).await
        }
        Commands::Logout => {
            commands::auth::cmd_logout(&store, &data_dir, cli.allow_insecure_http).await
        }
        Commands::Status(args) => commands::auth::cmd_status(&store, &data_dir, args),
        Commands::Unlock(args) => commands::auth::cmd_unlock(&store, &data_dir, args),
        Commands::Lock => commands::auth::cmd_lock(&data_dir),
        Commands::Sync(args) => {
            commands::sync::cmd_sync(&mut store, &data_dir, args, cli.allow_insecure_http).await
        }
        Commands::List(args) => commands::vault::cmd_list(&store, &data_dir, args),
        Commands::Search(args) => commands::vault::cmd_search(&store, &data_dir, args),
        Commands::Get(args) => commands::vault::cmd_get(&store, &data_dir, args),
        Commands::Add(args) => commands::vault::cmd_add(&store, &data_dir, *args),
        Commands::Edit(args) => commands::vault::cmd_edit(&store, &data_dir, args),
        Commands::Delete(args) => commands::vault::cmd_delete(&store, &data_dir, args),
        Commands::Restore(args) => commands::vault::cmd_restore(&store, &data_dir, args),
        Commands::Totp(args) => commands::tools::cmd_totp(&store, &data_dir, args),
        Commands::Generate(args) => commands::tools::cmd_generate(args),
        Commands::Audit(args) => commands::tools::cmd_audit(&store, &data_dir, args),
        Commands::Import(args) => commands::tools::cmd_import(&store, &data_dir, args),
        Commands::Export(args) => commands::tools::cmd_export(&store, &data_dir, args),
        Commands::Env(env_cmd) => match env_cmd.sub {
            EnvSubcommand::Run(args) => commands::tools::cmd_env_run(&store, &data_dir, args),
        },
        Commands::Recover(args) => {
            commands::auth::cmd_recover(&store, &data_dir, args, cli.allow_insecure_http).await
        }
    }
}
