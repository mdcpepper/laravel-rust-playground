//! PostgreSQL shared by concurrent Laravel test applications in one test binary.

mod repository;

pub use repository::database_url;

use std::sync::{Arc, Mutex, Weak};

use laravel::foundation::ApplicationBuilder;
use testcontainers_modules::{
    postgres::Postgres,
    testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner},
};

/// The last application to release its handle shuts down the server.
struct Server {
    /// Keeps the container running while Laravel leases isolated databases.
    _container: ContainerAsync<Postgres>,

    /// Base connection for Laravel's database refresh.
    url: String,
}

/// Points the test host at a temporary server for Laravel to lease databases from.
///
/// # Panics
///
/// Panics if Docker cannot start PostgreSQL or report its mapped port.
pub fn configure(builder: ApplicationBuilder) -> ApplicationBuilder {
    let server = shared_server();

    builder
        .with_env("DATABASE_URL", server.url.clone())
        .with_services(move |services| {
            services.instance_as(server);
        })
}

/// Serializes startup without keeping the container alive between independent tests.
fn shared_server() -> Arc<Server> {
    static SERVER: Mutex<Weak<Server>> = Mutex::new(Weak::new());

    let mut cached = SERVER.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

    if let Some(server) = cached.upgrade() {
        return server;
    }

    // Laravel calls synchronous factories inside a current-thread Tokio runtime.
    let server = std::thread::spawn(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("create PostgreSQL startup runtime")
            .block_on(start())
    })
    .join()
    .expect("PostgreSQL startup thread failed")
    .expect("start PostgreSQL testcontainer (is Docker running?)");

    let server = Arc::new(server);

    *cached = Arc::downgrade(&server);

    server
}

/// Starts the same PostgreSQL version as the development database on a Docker-assigned port.
async fn start() -> Result<Server, testcontainers_modules::testcontainers::TestcontainersError> {
    let password = laravel::str::random(32);

    let container = Postgres::default()
        .with_password(&password)
        .with_tag("18-alpine")
        .start()
        .await?;

    let host = container.get_host().await?;
    let port = container.get_host_port_ipv4(5432).await?;

    Ok(Server {
        url: format!("postgres://postgres:{password}@{host}:{port}/postgres"),
        _container: container,
    })
}
