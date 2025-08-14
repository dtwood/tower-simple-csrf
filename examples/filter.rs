use std::{
    collections::HashSet,
    sync::{LazyLock, Mutex},
};

use axum::{
    Form, Router,
    response::Html,
    routing::{get, post},
};
use headers::Origin;
use serde::Deserialize;
use tower_simple_csrf::CsrfLayer;

static ALLOWED_ORIGINS: LazyLock<[Origin; 1]> = LazyLock::new(|| {
    [
        Origin::try_from_parts("http", "localhost", Some(3000)).unwrap(),
    ]
});

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let app = Router::new()
        .route("/", get(root))
        .route("/users", get(list_users))
        .route("/users", post(create_user))
        .layer(CsrfLayer::new(&*ALLOWED_ORIGINS));

    let listener = tokio::net::TcpListener::bind("[::]:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn root() -> Html<&'static str> {
    Html(
        r#"<html><head></head><body><form action="http://localhost:3000/users" method="post"><input type="text" id="name" name="name" /><input type="submit" /></form></body></html>"#,
    )
}

static USERS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

async fn list_users() -> Html<String> {
    let users = USERS
        .lock()
        .unwrap()
        .iter()
        .map(|x| format!("<li>{x}</li>"))
        .collect::<Vec<_>>()
        .join(" ");

    Html(format!(
        "<html><head></head><body><h1>Users</h1><ul>{users}</ul></body></html>"
    ))
}
async fn create_user(Form(payload): Form<CreateUser>) -> Html<String> {
    let user = payload.name;
    USERS.lock().unwrap().insert(user.clone());

    let users = USERS
        .lock()
        .unwrap()
        .iter()
        .map(|x| format!("<li>{x}</li>"))
        .collect::<Vec<_>>()
        .join(" ");

    Html(format!(
        "<html><head></head><body><h1>Users</h1>Created {user}<ul>{users}</ul></body></html>"
    ))
}

#[derive(Deserialize)]
struct CreateUser {
    name: String,
}
