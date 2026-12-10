pub mod device;
pub mod kiro_cli;
pub mod kiro_credentials;
pub mod kiro_ide;
pub mod manager;
pub mod refresh;
pub mod token_store;

pub use kiro_credentials::{KiroAuthMethod, KiroCredentials};
pub use manager::{KiroAuthManager, KiroLoginMethod};

/// True when a Kiro IDE or kiro-cli credential exists, expired or not.
pub fn has_external_login(deps: &crate::paths::DirResolverEnv) -> bool {
    kiro_ide::read_ide_credentials_for(deps, true).is_some()
        || kiro_cli::get_kiro_cli_social_token_for(deps).is_some()
        || kiro_cli::get_kiro_cli_credentials_for(deps, true).is_some()
}
