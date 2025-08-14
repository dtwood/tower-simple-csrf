use std::task::{Context, Poll};

use axum::{
    extract::Request,
    http::{
        self, StatusCode,
        header::{HOST, ORIGIN},
    },
    response::Response,
};
use futures::future::BoxFuture;
use headers::{Header as _, Host, Origin};
use tower_layer::Layer;
use tower_service::Service;

#[derive(Debug, Clone)]
pub struct CsrfLayer {
    origins: &'static [Origin],
}

impl CsrfLayer {
    pub fn new(origins: &'static [Origin]) -> Self {
        Self { origins }
    }
}

impl<S> Layer<S> for CsrfLayer {
    type Service = CsrfService<S>;

    fn layer(&self, service: S) -> Self::Service {
        CsrfService {
            origins: self.origins,
            service,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CsrfService<S> {
    origins: &'static [Origin],
    service: S,
}

impl<S> CsrfService<S> {
    fn should_accept<Q>(&self, request: &Request<Q>) -> bool {
        // Step 1
        if request.method().is_safe() {
            tracing::trace!("Accepting because method is safe");
            return true;
        }

        // Step 2
        let origin = request.headers().get_all(ORIGIN);
        let origin = Origin::decode(&mut origin.iter());

        if let Ok(origin) = origin.as_ref() {
            if self.origins.iter().any(|o| o == origin) {
                tracing::trace!("Accepting because origin matches");
                return true;
            }
        };

        // Step 3
        let sec_fetch_site = request.headers().get("Sec-Fetch-Site");

        if let Some(sec_fetch_site) = sec_fetch_site {
            // Step 3.1
            if sec_fetch_site == "same-origin" {
                tracing::trace!("Accepting because Sec-Fetch-Site is same-origin");
                return true;
            }
            if sec_fetch_site == "none" {
                tracing::trace!("Accepting because Sec-Fetch-Site is none");
                return true;
            }

            // Step 3.2
            tracing::trace!("CSRF detected from Sec-Fetch-Site header");
            return false;
        } else {
            match origin {
                // Step 4
                Err(_) => {
                    tracing::trace!("Accepting because Origin and Sec-Fetch-Site are unset");
                    return true;
                }
                Ok(origin) => {
                    // Step 5
                    let host = request.headers().get_all(HOST);
                    let host = Host::decode(&mut host.iter());

                    if let Ok(host) = host {
                        if host.hostname() == origin.hostname() && host.port() == origin.port() {
                            tracing::trace!("Accepting because the Host and Origin headers match");
                            return true;
                        }
                    }

                    tracing::trace!("CSRF detected from difference in Host and Origin headers");
                    return false;
                }
            }
        }
    }
}

impl<S, Q, R> Service<Request<Q>> for CsrfService<S>
where
    S: Service<Request<Q>, Response = Response<R>> + 'static,
    S::Future: 'static + Send,
    R: Default,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&mut self, request: Request<Q>) -> Self::Future {
        let should_accept = self.should_accept(&request);

        if should_accept {
            Box::pin(self.service.call(request))
        } else {
            Box::pin(async move { make_layer_error() })
        }
    }
}

fn make_layer_error<T: Default, E>() -> Result<http::Response<T>, E> {
    let mut response = http::Response::default();

    *response.status_mut() = StatusCode::FORBIDDEN;

    Ok(response)
}
