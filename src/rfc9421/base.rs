//! Step 2 of the verification: the parameters and covered components of a
//! signature, and the text that it signs (sage-spec `03-rfc9421.md` §2 to §4).

use super::components::SignatureComponent::{
    self, Authority, Header, Method, Query, Req, Scheme, Status, TargetUri,
};
use super::digest::check_body;
use super::received::{signature_fields, ReceivedSignature, CONTENT_DIGEST, SIGNATURE};
use super::target::Target;
use super::SignatureAlgorithm;
use crate::rejection::{Reason, Rejection};
use http::{HeaderMap, Request, Response};

/// What a signature can cover of a request.
pub(super) struct RequestParts<'a> {
    method: &'a str,
    uri: String,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}

impl<'a> RequestParts<'a> {
    pub fn new<B>(request: &'a Request<B>, body: &'a [u8]) -> Self {
        RequestParts {
            method: request.method().as_str(),
            uri: request.uri().to_string(),
            headers: request.headers(),
            body,
        }
    }
}

/// What a signature can cover of a response.
pub(super) struct ResponseParts<'a> {
    status: u16,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}

impl<'a> ResponseParts<'a> {
    pub fn new<B>(response: &'a Response<B>, body: &'a [u8]) -> Self {
        ResponseParts {
            status: response.status().as_u16(),
            headers: response.headers(),
            body,
        }
    }
}

/// Check the parameters and the coverage of a request signature, and rebuild
/// the text that it signs.
pub(super) fn request_base(
    signature: &ReceivedSignature,
    request: &RequestParts<'_>,
) -> Result<String, Rejection> {
    let params = signature.params();
    if params.nonce.is_none() {
        return Err(refuse_params("the request signature has no nonce"));
    }
    check_params(signature)?;
    let covered = signature.components();
    check_covered(covered, |component| {
        matches!(
            component,
            Method | TargetUri | Authority | Scheme | Query | Header(_)
        )
    })?;
    let mut required = vec![Method, TargetUri, Authority];
    if !request.body.is_empty() {
        required.push(Header(CONTENT_DIGEST.into()));
    }
    check_required(covered, &required)?;
    let target = target(request)?;
    build(signature, |component| {
        request_value(component, request, &target)
    })
}

/// Check the request that a response answers: it is signed, its signature fields
/// keep the rules for every signed message, and its digest is that of its body.
/// Its signature is not verified: a server does that before it answers.
fn check_answered(request: &RequestParts<'_>) -> Result<(), Rejection> {
    if !request.headers.contains_key(SIGNATURE) {
        return Err(Rejection::new(
            Reason::UnsignedRequest,
            "the request that the response answers has no signature",
        ));
    }
    if !request.body.is_empty() && !request.headers.contains_key(CONTENT_DIGEST) {
        return Err(refuse_coverage(
            "the request has a body but no Content-Digest",
        ));
    }
    signature_fields(request.headers)?;
    check_body(request.headers, request.body)
}

/// Check the parameters and the coverage of the signature of a response to
/// `request`, and rebuild the text that it signs.
pub(super) fn response_base(
    signature: &ReceivedSignature,
    response: &ResponseParts<'_>,
    request: &RequestParts<'_>,
) -> Result<String, Rejection> {
    check_params(signature)?;
    check_answered(request)?;
    let covered = signature.components();
    check_covered(covered, |component| match component {
        Status | Header(_) => true,
        Req(inner) => matches!(
            **inner,
            Method | TargetUri | Authority | Scheme | Query | Header(_)
        ),
        _ => false,
    })?;
    let mut required = vec![
        Status,
        Method.req(),
        TargetUri.req(),
        Authority.req(),
        Header(SIGNATURE.into()).req(),
    ];
    if request.headers.contains_key(CONTENT_DIGEST) {
        required.push(Header(CONTENT_DIGEST.into()).req());
    }
    if !response.body.is_empty() {
        required.push(Header(CONTENT_DIGEST.into()));
    }
    check_required(covered, &required)?;
    let target = target(request)?;
    build(signature, |component| match component {
        Status if (100..600).contains(&response.status) => Ok(response.status.to_string()),
        Header(name) => field_value(response.headers, name),
        Req(inner) => request_value(inner, request, &target),
        _ => Err(no_value()),
    })
}

fn refuse_params(detail: &'static str) -> Rejection {
    Rejection::new(Reason::Parameters, detail)
}

fn refuse_coverage(detail: &'static str) -> Rejection {
    Rejection::new(Reason::Coverage, detail)
}

fn no_value() -> Rejection {
    Rejection::new(Reason::Canonicalize, "a covered component has no value")
}

/// The rules that requests and responses share.
fn check_params(signature: &ReceivedSignature) -> Result<(), Rejection> {
    let params = signature.params();
    if params.key_id.is_none() || params.created.is_none() {
        return Err(refuse_params("the signature has no keyid or no created"));
    }
    if !params.nonce.as_deref().is_none_or(is_nonce) {
        return Err(refuse_params(
            "the nonce is not 16 to 64 letters, digits, - and _",
        ));
    }
    let known = |alg: &str| SignatureAlgorithm::parse(alg).is_some();
    if !params.alg.as_deref().is_none_or(known) {
        return Err(Rejection::new(
            Reason::Algorithm,
            "alg is not an algorithm of the profile",
        ));
    }
    Ok(())
}

fn is_nonce(nonce: &str) -> bool {
    (16..=64).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_covered(
    covered: &[SignatureComponent],
    is_allowed: impl Fn(&SignatureComponent) -> bool,
) -> Result<(), Rejection> {
    if !covered.iter().all(is_allowed) {
        return Err(refuse_coverage(
            "a covered component does not belong to this kind of message",
        ));
    }
    if (1..covered.len()).any(|i| covered[..i].contains(&covered[i])) {
        return Err(refuse_coverage("a component is covered twice"));
    }
    Ok(())
}

fn check_required(
    covered: &[SignatureComponent],
    required: &[SignatureComponent],
) -> Result<(), Rejection> {
    if required.iter().all(|component| covered.contains(component)) {
        Ok(())
    } else {
        Err(refuse_coverage("a required component is not covered"))
    }
}

fn target(request: &RequestParts<'_>) -> Result<Target, Rejection> {
    let target = Target::parse(request.uri.clone())?;
    if target.has_normal_authority() {
        Ok(target)
    } else {
        Err(refuse_coverage("the authority is not in its normal form"))
    }
}

fn request_value(
    component: &SignatureComponent,
    request: &RequestParts<'_>,
    target: &Target,
) -> Result<String, Rejection> {
    Ok(match component {
        Method => request.method.to_owned(),
        TargetUri => target.uri.clone(),
        Authority => target.authority().to_owned(),
        Scheme => target.scheme().to_owned(),
        Query => target.query().to_owned(),
        Header(name) => field_value(request.headers, name)?,
        Status | Req(_) => return Err(no_value()),
    })
}

/// The lines of a field, trimmed and joined with `, `.
fn field_value(headers: &HeaderMap, name: &str) -> Result<String, Rejection> {
    let lines = headers
        .get_all(name)
        .iter()
        .map(|line| line.to_str().map(|line| line.trim_matches([' ', '\t'])))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            Rejection::new(Reason::Canonicalize, "a covered field is not visible ASCII")
        })?;
    if lines.is_empty() {
        return Err(no_value());
    }
    Ok(lines.join(", "))
}

/// One line for each covered component, and the line of the parameters.
fn build(
    signature: &ReceivedSignature,
    value: impl Fn(&SignatureComponent) -> Result<String, Rejection>,
) -> Result<String, Rejection> {
    let mut base = String::new();
    for component in signature.components() {
        base.push_str(&format!("{component}: {}\n", value(component)?));
    }
    base.push_str(&format!("\"@signature-params\": {}", signature.value()));
    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rfc9421::content_digest;

    const PARAMS: &str = r#"keyid="k";created=1;nonce="0123456789abcdef""#;
    const REQUEST: &str = r#""@method" "@target-uri" "@authority""#;
    const RESPONSE: &str = r#""@status" "@method";req "@target-uri";req "@authority";req "content-digest";req "signature";req"#;

    fn signature(covered: &str, params: &str) -> ReceivedSignature {
        ReceivedSignature::from_input(&format!("sig1=({covered});{params}")).unwrap()
    }

    fn request(uri: &str) -> Request<()> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-digest", content_digest(b""))
            .header("signature-input", "sig1=()")
            .header("signature", "sig1=:AQ==:")
            .header("x-a", " one ")
            .header("x-a", "two\t")
            .header("x-empty", "")
            .header("x-latin", http::HeaderValue::from_bytes(b"\xe9").unwrap())
            .body(())
            .unwrap()
    }

    fn of_request(covered: &str, params: &str, body: &[u8]) -> Result<String, Reason> {
        let request = request("https://a.example/x?y=1");
        request_base(
            &signature(covered, params),
            &RequestParts::new(&request, body),
        )
        .map_err(|e| e.reason())
    }

    fn of_response(covered: &str, params: &str, body: &[u8]) -> Result<String, Reason> {
        let response = Response::builder()
            .status(200)
            .header("content-digest", "answer")
            .body(())
            .unwrap();
        let request = request("https://a.example/x?y=1");
        response_base(
            &signature(covered, params),
            &ResponseParts::new(&response, body),
            &RequestParts::new(&request, &[]),
        )
        .map_err(|e| e.reason())
    }

    #[test]
    fn a_request_base_has_a_line_for_each_component() {
        let covered = format!(r#"{REQUEST} "@scheme" "@query" "x-a" "x-empty""#);
        assert_eq!(
            of_request(&covered, PARAMS, b"").unwrap(),
            format!(
                "\"@method\": POST\n\
                 \"@target-uri\": https://a.example/x?y=1\n\
                 \"@authority\": a.example\n\
                 \"@scheme\": https\n\
                 \"@query\": ?y=1\n\
                 \"x-a\": one, two\n\
                 \"x-empty\": \n\
                 \"@signature-params\": ({covered});{PARAMS}"
            )
        );
    }

    #[test]
    fn a_response_base_takes_the_components_with_req_from_the_request() {
        let covered = format!(r#"{RESPONSE} "@query";req "@scheme";req "content-digest""#);
        let digest = content_digest(b"");
        assert_eq!(
            of_response(&covered, PARAMS, b"").unwrap(),
            format!(
                "\"@status\": 200\n\
                 \"@method\";req: POST\n\
                 \"@target-uri\";req: https://a.example/x?y=1\n\
                 \"@authority\";req: a.example\n\
                 \"content-digest\";req: {digest}\n\
                 \"signature\";req: sig1=:AQ==:\n\
                 \"@query\";req: ?y=1\n\
                 \"@scheme\";req: https\n\
                 \"content-digest\": answer\n\
                 \"@signature-params\": ({covered});{PARAMS}"
            )
        );
    }

    #[test]
    fn a_signature_covers_the_components_of_its_message() {
        let digest = format!(r#"{REQUEST} "content-digest""#);
        for (covered, body, want) in [
            (REQUEST.to_string(), &b""[..], None),
            (digest.clone(), b"", None),
            (digest.clone(), b"{}", None),
            (REQUEST.to_string(), b"{}", Some(Reason::Coverage)),
            (
                format!(r#"{REQUEST} "@status""#),
                b"",
                Some(Reason::Coverage),
            ),
            (
                format!(r#"{REQUEST} "@method";req"#),
                b"",
                Some(Reason::Coverage),
            ),
            (
                format!(r#"{REQUEST} "@method""#),
                b"",
                Some(Reason::Coverage),
            ),
            (
                format!(r#"{REQUEST} "date""#),
                b"",
                Some(Reason::Canonicalize),
            ),
            (
                format!(r#"{REQUEST} "x-latin""#),
                b"",
                Some(Reason::Canonicalize),
            ),
            (
                REQUEST.replace("\"@method\" ", ""),
                b"",
                Some(Reason::Coverage),
            ),
            (
                REQUEST.replace("\"@target-uri\" ", ""),
                b"",
                Some(Reason::Coverage),
            ),
            (
                REQUEST.replace(" \"@authority\"", ""),
                b"",
                Some(Reason::Coverage),
            ),
        ] {
            assert_eq!(of_request(&covered, PARAMS, body).err(), want, "{covered}");
        }
        let digest = format!(r#"{RESPONSE} "content-digest""#);
        for (covered, body, want) in [
            (RESPONSE.to_string(), &b""[..], None),
            (digest.clone(), b"{}", None),
            (RESPONSE.to_string(), b"{}", Some(Reason::Coverage)),
            (
                format!(r#"{RESPONSE} "@method""#),
                b"",
                Some(Reason::Coverage),
            ),
            (
                format!(r#"{RESPONSE} "@status";req"#),
                b"",
                Some(Reason::Coverage),
            ),
            (
                format!(r#"{RESPONSE} "@status""#),
                b"",
                Some(Reason::Coverage),
            ),
            (
                format!(r#"{RESPONSE} "date";req"#),
                b"",
                Some(Reason::Canonicalize),
            ),
            (
                RESPONSE.replace("\"@status\" ", ""),
                b"",
                Some(Reason::Coverage),
            ),
            (
                RESPONSE.replace("\"@method\";req ", ""),
                b"",
                Some(Reason::Coverage),
            ),
            (
                RESPONSE.replace("\"@target-uri\";req ", ""),
                b"",
                Some(Reason::Coverage),
            ),
            (
                RESPONSE.replace("\"@authority\";req ", ""),
                b"",
                Some(Reason::Coverage),
            ),
            (
                RESPONSE.replace("\"content-digest\";req ", ""),
                b"",
                Some(Reason::Coverage),
            ),
            (
                RESPONSE.replace(" \"signature\";req", ""),
                b"",
                Some(Reason::Coverage),
            ),
        ] {
            assert_eq!(of_response(&covered, PARAMS, body).err(), want, "{covered}");
        }
    }

    #[test]
    fn a_signature_has_the_parameters_of_its_message() {
        let nonce = |nonce: &str| format!(r#"keyid="k";created=1;nonce="{nonce}""#);
        for (params, of_requests, of_responses) in [
            (PARAMS.to_string(), None, None),
            (
                r#"keyid="k";created=1"#.into(),
                Some(Reason::Parameters),
                None,
            ),
            (format!(r#"{PARAMS};alg="ed25519""#), None, None),
            (format!(r#"{PARAMS};alg="ecdsa-p256-sha256""#), None, None),
            (
                format!(r#"{PARAMS};alg="rsa-pss-sha512""#),
                Some(Reason::Algorithm),
                Some(Reason::Algorithm),
            ),
            (nonce(&"a".repeat(16)), None, None),
            (nonce(&"-_9Z".repeat(16)), None, None),
            (
                nonce(&"a".repeat(15)),
                Some(Reason::Parameters),
                Some(Reason::Parameters),
            ),
            (
                nonce(&"a".repeat(65)),
                Some(Reason::Parameters),
                Some(Reason::Parameters),
            ),
            (
                nonce("0123456789abcde+"),
                Some(Reason::Parameters),
                Some(Reason::Parameters),
            ),
            (
                PARAMS.replace("created=1;", ""),
                Some(Reason::Parameters),
                Some(Reason::Parameters),
            ),
            (
                PARAMS.replace("keyid=\"k\";", ""),
                Some(Reason::Parameters),
                Some(Reason::Parameters),
            ),
        ] {
            assert_eq!(
                of_request(REQUEST, &params, b"").err(),
                of_requests,
                "{params}"
            );
            assert_eq!(
                of_response(RESPONSE, &params, b"").err(),
                of_responses,
                "{params}"
            );
        }
    }

    #[test]
    fn the_target_is_absolute_and_has_a_normal_authority() {
        for (uri, want) in [
            ("https://a.example/", None),
            ("/x", Some(Reason::Canonicalize)),
            ("ws://a.example/", Some(Reason::Canonicalize)),
            ("https://A.example/", Some(Reason::Coverage)),
            ("https://a.example:443/", Some(Reason::Coverage)),
        ] {
            let request = request(uri);
            let parts = RequestParts::new(&request, &[]);
            let base = request_base(&signature(REQUEST, PARAMS), &parts);
            assert_eq!(base.err().map(|e| e.reason()), want, "{uri}");
            let response = Response::new(());
            let base = response_base(
                &signature(RESPONSE, PARAMS),
                &ResponseParts::new(&response, &[]),
                &parts,
            );
            assert_eq!(base.err().map(|e| e.reason()), want, "{uri}");
        }
    }

    #[test]
    fn a_response_answers_a_signed_request() {
        let covered = signature(RESPONSE, PARAMS);
        let check = |status: u16, unsigned: &str| {
            let mut request = request("https://a.example/");
            request.headers_mut().remove(unsigned);
            let response = Response::builder().status(status).body(()).unwrap();
            response_base(
                &covered,
                &ResponseParts::new(&response, &[]),
                &RequestParts::new(&request, &[]),
            )
            .err()
            .map(|e| e.reason())
        };
        assert_eq!(check(599, "x-a"), None);
        assert_eq!(check(600, "x-a"), Some(Reason::Canonicalize));
        assert_eq!(check(200, "signature"), Some(Reason::UnsignedRequest));
        assert_eq!(check(200, "signature-input"), Some(Reason::Malformed));
        // Only a digest that the request carries is required.
        let covered = RESPONSE.replace("\"content-digest\";req ", "");
        let mut request = request("https://a.example/");
        request.headers_mut().remove("content-digest");
        let base = response_base(
            &signature(&covered, PARAMS),
            &ResponseParts::new(&Response::new(()), &[]),
            &RequestParts::new(&request, &[]),
        );
        assert!(base.is_ok());
    }
}
