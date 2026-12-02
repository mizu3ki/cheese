use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Response, StatusCode,
    header::{self, HeaderValue},
};
use serde::Serialize;
use serde_json::json;

use super::Error;

pub(super) type Reply = Response<UnsyncBoxBody<Bytes, Infallible>>;

pub(super) fn body(status: StatusCode, contents: impl Into<Bytes>) -> Reply {
    let mut reply = Response::new(Full::new(contents.into()).boxed_unsync());
    *reply.status_mut() = status;
    reply
}

pub(super) fn empty(status: StatusCode) -> Reply {
    body(status, Bytes::new())
}

pub(super) fn json(status: StatusCode, value: impl Serialize) -> Reply {
    let mut reply = body(
        status,
        serde_json::to_vec(&value).expect("serializable API response"),
    );
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    reply
}

pub(super) fn error(error: Error) -> Reply {
    json(error.status, json!({ "message": error.message }))
}

pub(super) fn redirect(status: StatusCode, target: &'static str) -> Reply {
    let mut reply = empty(status);
    reply
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static(target));
    reply
}
