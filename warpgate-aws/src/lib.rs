use tokio::sync::OnceCell;
use warpgate_tls::TlsCryptoLevel;

mod ec2;
mod eks;
mod elasticache;
mod error;
mod http_client;
mod rds;
mod region;
mod s3;

pub use ec2::{Ec2InstanceInfo, find_instance_by_ip, is_running_on_ec2, send_ssh_public_key};
pub use eks::{EksClusterInfo, find_eks_cluster_by_url, generate_eks_token};
pub use elasticache::{RedisIamService, generate_redis_iam_auth_token};
pub use error::AwsError;
pub use rds::generate_rds_auth_token;
pub use region::{get_imds_region, parse_eks_region, parse_rds_region};
pub use s3::{
    AutoCredentials, S3Credentials, S3MultipartUpload, S3Storage, S3StorageConfig,
    StaticCredentials,
};

/// Boxed: `ConfigLoader::load` is an ~11 KB future that would otherwise be
/// inlined into every caller up to the protocol auth paths.
async fn load_config(
    loader: aws_config::ConfigLoader,
    crypto_level: TlsCryptoLevel,
) -> aws_config::SdkConfig {
    Box::pin(
        loader
            .http_client(http_client::http_client(crypto_level))
            .load(),
    )
    .await
}

/// Cached EC2 detection result
static EC2_DETECTION: OnceCell<bool> = OnceCell::const_new();

/// Cached IMDS region
static IMDS_REGION: OnceCell<Option<String>> = OnceCell::const_new();

/// Check if running on EC2 (cached, 1s timeout on first call)
pub async fn check_ec2() -> bool {
    *EC2_DETECTION
        .get_or_init(|| async { is_running_on_ec2().await })
        .await
}

/// Get the IMDS region (cached)
pub async fn cached_imds_region() -> Option<String> {
    IMDS_REGION
        .get_or_init(|| async { get_imds_region().await })
        .await
        .clone()
}
