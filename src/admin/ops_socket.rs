use super::*;

impl AdminApp {
    #[cfg(unix)]
    pub(super) fn handle_ops_socket(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: Option<&HeaderMap>,
        require_bearer_token: bool,
    ) -> AdminResponse {
        if path.len() > MAX_ADMIN_PATH_BYTES {
            return json_response(StatusCode::URI_TOO_LONG, br#"{"error":"path_too_large"}"#);
        }
        if query.is_some_and(|query| query.len() > MAX_ADMIN_QUERY_BYTES) {
            return json_response(StatusCode::URI_TOO_LONG, br#"{"error":"query_too_large"}"#);
        }
        let known_read_only_path = matches!(
            path,
            "/_fluxheim/status"
                | "/_fluxheim/operational-status"
                | "/_fluxheim/cache/status"
                | "/_fluxheim/load-balancer/status"
                | "/_fluxheim/udp/status"
                | "/_fluxheim/snapshots"
        ) || path == self.health_path;
        if method != "GET" {
            return if known_read_only_path {
                json_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    br#"{"error":"method_not_allowed"}"#,
                )
            } else {
                json_response(StatusCode::NOT_FOUND, br#"{"error":"not_found"}"#)
            };
        }
        if require_bearer_token
            || matches!(
                path,
                "/_fluxheim/snapshots" | "/_fluxheim/operational-status"
            )
        {
            match authorize_admin_route(
                method,
                path,
                headers.and_then(authorization_header),
                &self.token,
                self.operational_token.as_ref(),
            ) {
                AdminAuthorization::Control | AdminAuthorization::Observer => {}
                AdminAuthorization::ForbiddenObserver => {
                    return json_response(StatusCode::FORBIDDEN, br#"{"error":"forbidden"}"#);
                }
                AdminAuthorization::Invalid => {
                    return json_response(StatusCode::UNAUTHORIZED, br#"{"error":"unauthorized"}"#);
                }
            }
        }

        match path {
            "/_fluxheim/operational-status" => self.operational_response(method, query),
            "/_fluxheim/status" => self.status_response(),
            "/_fluxheim/cache/status" => self.cache_status_response(),
            "/_fluxheim/load-balancer/status" => self.load_balancer_status_response(),
            "/_fluxheim/udp/status" => self.udp_status_response(),
            "/_fluxheim/snapshots" => self.snapshots_response(),
            path if path == self.health_path => self.health_response(),
            _ => json_response(StatusCode::NOT_FOUND, br#"{"error":"not_found"}"#),
        }
    }
}
