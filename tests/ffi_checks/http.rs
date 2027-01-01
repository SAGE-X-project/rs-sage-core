//! The suite `rfc9421`.

use crate::c::{check_message, Guard, Message};
use crate::{expect, key, text, Verdict};
use sage_crypto_core::rfc9421::content_digest;
use serde_json::Value;

/// A vector gives a message as received, in `fields`, or what was signed and
/// the signature. Both are checked as received.
pub fn check(v: &Value) -> Result<(), String> {
    let (input, output) = (&v["input"], &v["output"]);
    if input.get("fields").is_none() {
        let signature = [
            ("signature-input", text(output, "signature_input")),
            ("signature", text(output, "signature")),
        ];
        let asked = input.get("request").map(|asked| {
            let signature = [
                ("signature-input", text(output, "request_signature_input")),
                ("signature", text(output, "request_signature")),
            ];
            published(asked, signature)
        });
        let message = published(input, signature);
        let now = input["created"].as_i64().unwrap();
        return expect(
            v,
            receive(&Guard::new(now - 3600), input, asked, message, now),
        );
    }
    let now = input["verify_at"].as_i64().unwrap();
    let guard = Guard::new(now - 3600);
    let received = |message: &Value| {
        let asked = message.get("request").map(as_received);
        receive(&guard, message, asked, as_received(message), now)
    };
    for earlier in input["prior"].as_array().into_iter().flatten() {
        received(earlier).map_err(|code| format!("earlier message refused with {code}"))?;
    }
    for (i, earlier) in (input["rejected_first"].as_array().into_iter().flatten()).enumerate() {
        let code = received(earlier).expect_err("an earlier message is accepted");
        assert_eq!(output["rejected_first"][i], *code);
    }
    expect(v, received(input))
}

fn receive(
    guard: &Guard,
    input: &Value,
    asked: Option<Message>,
    message: Message,
    now: i64,
) -> Verdict {
    let key = key(text(input, "key_label"));
    match asked {
        None => check_message(guard, &message, None, &key, now),
        Some(asked) => check_message(guard, &asked, Some(&message), &key, now),
    }
}

fn as_received(message: &Value) -> Message {
    let lines = message["fields"].as_array().unwrap().iter();
    let lines = lines.map(|line| (string(&line[0]), string(&line[1])));
    of(message, lines.collect())
}

fn published(message: &Value, signature: [(&str, &str); 2]) -> Message {
    let headers = message["headers"].as_object().unwrap().iter();
    let digest = content_digest(text(message, "body").as_bytes());
    let added = [("content-digest", digest.as_str())]
        .into_iter()
        .chain(signature)
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
    let lines = headers
        .map(|(name, value)| (name.clone(), string(value)))
        .chain(added);
    of(message, lines.collect())
}

fn of(message: &Value, lines: Vec<(String, String)>) -> Message {
    let optional = |member: &str| message[member].as_str().unwrap_or_default().to_owned();
    Message {
        method: optional("method"),
        uri: optional("url"),
        status: message["status"].as_i64().unwrap_or_default() as i32,
        lines,
        body: text(message, "body").to_owned(),
    }
}

fn string(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}
