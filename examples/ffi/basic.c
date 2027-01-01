#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../../include/sage_crypto.h"

void print_hex(const char* label, const uint8_t* data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

static void to_hex(const uint8_t* data, size_t len, char* out) {
    for (size_t i = 0; i < len; i++) {
        snprintf(out + 2 * i, 3, "%02x", data[i]);
    }
}

/* The registry record of an agent with one Ed25519 key. A real host reads it
 * from the registry; it does not make it. */
static int make_record(const SageKeyPair* keypair, const char* did, char* json, size_t size) {
    uint8_t private_key[32], public_key[32], proof[64];
    size_t private_len = sizeof(private_key), public_len = sizeof(public_key);
    size_t proof_len = sizeof(proof);
    SageResult result =
        sage_keypair_export(keypair, private_key, &private_len, public_key, &public_len);
    sage_secure_zero(private_key, sizeof(private_key));
    if (result != SAGE_SUCCESS ||
        sage_key_pop_generate(keypair, did, proof, &proof_len) != SAGE_SUCCESS) {
        return 0;
    }
    char key_hex[2 * sizeof(public_key) + 1], proof_hex[2 * sizeof(proof) + 1];
    to_hex(public_key, public_len, key_hex);
    to_hex(proof, proof_len, proof_hex);
    int written = snprintf(
        json, size,
        "{\"did\":\"%s\",\"name\":\"\",\"description\":\"\",\"endpoint\":\"\","
        "\"capabilities\":\"\",\"owner\":\"\",\"is_active\":true,"
        "\"public_kem_key\":\"\",\"created_at\":0,\"updated_at\":0,"
        "\"keys\":[{\"type\":1,\"key_data\":\"%s\",\"signature\":\"%s\","
        "\"verified\":false,\"created_at\":0}]}",
        did, key_hex, proof_hex);
    return written > 0 && (size_t)written < size;
}

/* Sign a request as a client, then check it twice as its server. */
static int http_example(const SageKeyPair* keypair) {
    const char* did = "did:sage:ethereum:0x1111111111111111111111111111111111111111";
    const char* body = "{\"amount\":1}";
    struct timespec clock;
    timespec_get(&clock, TIME_UTC);
    double now = (double)clock.tv_sec + (double)clock.tv_nsec / 1e9;
    int ok = 0;
    char json[1024];
    char signer_did[262]; /* the canonical form has at most 261 bytes */
    size_t signer_did_len = sizeof(signer_did) - 1;
    SageHttpHeader headers[4] = {{"content-type", "application/json"}};
    size_t added = 3;
    SageHttpSigner* signer = NULL;
    SageReplayGuard* guard = NULL;
    SageHttpRequest request = {.method = "POST",
                               .uri = "https://agent-b.example/mcp",
                               .headers = headers,
                               .headers_count = 1,
                               .body = (const uint8_t*)body,
                               .body_len = strlen(body)};

    if (sage_http_signer_new(keypair, &signer) != SAGE_SUCCESS ||
        sage_http_signer_set_key_id(signer, did) != SAGE_SUCCESS ||
        sage_http_signer_sign_request(signer, &request, headers + 1, &added) != SAGE_SUCCESS) {
        fprintf(stderr, "Failed to sign the request: %s\n", sage_last_error());
        sage_http_signer_free(signer);
        return 0;
    }
    request.headers_count = 1 + added;
    printf("\nSigned an HTTP request, %zu headers added\n", added);

    /* The server: who says it signed this, and what does the registry have? */
    SageResult result = sage_http_claimed_signer(
        request.headers, request.headers_count, (uint8_t*)signer_did, &signer_did_len);
    if (result == SAGE_SUCCESS && make_record(keypair, did, json, sizeof(json))) {
        signer_did[signer_did_len] = '\0';
        SageRecord record = {(const uint8_t*)json, strlen(json), clock.tv_sec, 60};
        SageHttpCheck check = {signer_did, now, 300, 60};
        /* A guard refuses what is older than itself. This one starts earlier,
         * as in a server that has run for an hour. */
        if (sage_replay_guard_new(now - 3600, 16384, 131072, &guard) == SAGE_SUCCESS) {
            result = sage_http_check_request(guard, &request, &check, &record);
            SageResult again = sage_http_check_request(guard, &request, &check, &record);
            ok = result == SAGE_SUCCESS && again == SAGE_ERROR_VERIFICATION_FAILED;
            /* The reason is for the local log. The client gets a 401. */
            printf("Checked the request of %s: %s; sent again: %s\n", signer_did,
                   result == SAGE_SUCCESS ? "accepted" : "refused", sage_last_error());
        }
    }
    if (!ok) {
        fprintf(stderr, "HTTP example failed\n");
    }
    sage_replay_guard_free(guard);
    sage_http_headers_free(headers + 1, added);
    sage_http_signer_free(signer);
    return ok;
}

int main() {
    // Initialize library
    SageResult result = sage_init();
    if (result != SAGE_SUCCESS) {
        fprintf(stderr, "Failed to initialize SAGE library\n");
        return 1;
    }

    printf("SAGE Crypto Core FFI Example\n");
    printf("Version: %s\n\n", sage_version());

    // Generate Ed25519 key pair
    SageKeyPair* keypair = NULL;
    result = sage_keypair_generate(SAGE_KEY_TYPE_ED25519, &keypair);
    if (result != SAGE_SUCCESS) {
        fprintf(stderr, "Failed to generate key pair: %d\n", result);
        return 1;
    }
    printf("Generated Ed25519 key pair\n");

    // Get key ID
    char key_id[65];
    size_t key_id_len = sizeof(key_id);
    result = sage_keypair_get_key_id(keypair, key_id, &key_id_len);
    if (result == SAGE_SUCCESS) {
        key_id[key_id_len] = '\0';
        printf("Key ID: %s\n", key_id);
    }

    // Export keys
    uint8_t private_key[32];
    uint8_t public_key[32];
    size_t private_len = sizeof(private_key);
    size_t public_len = sizeof(public_key);
    
    result = sage_keypair_export(keypair, private_key, &private_len, public_key, &public_len);
    if (result == SAGE_SUCCESS) {
        print_hex("Private key", private_key, private_len);
        print_hex("Public key", public_key, public_len);
    }

    // Sign a message
    const char* message = "Hello, SAGE!";
    SageSignature* signature = NULL;
    
    result = sage_sign(keypair, (const uint8_t*)message, strlen(message), &signature);
    if (result != SAGE_SUCCESS) {
        fprintf(stderr, "Failed to sign message: %d\n", result);
        sage_keypair_free(keypair);
        return 1;
    }
    printf("\nSigned message: \"%s\"\n", message);

    // Export signature
    uint8_t sig_bytes[65]; /* Ed25519 64 bytes; secp256k1 r||s||v is 65 */
    size_t sig_len = sizeof(sig_bytes);
    result = sage_signature_export(signature, sig_bytes, &sig_len);
    if (result == SAGE_SUCCESS) {
        print_hex("Signature", sig_bytes, sig_len);
    }

    // Verify signature
    result = sage_verify_with_keypair(keypair, (const uint8_t*)message, strlen(message), signature);
    if (result == SAGE_SUCCESS) {
        printf("Signature verified successfully!\n");
    } else {
        fprintf(stderr, "Signature verification failed!\n");
    }

    // Test with wrong message
    const char* wrong_message = "Wrong message";
    result = sage_verify_with_keypair(keypair, (const uint8_t*)wrong_message, strlen(wrong_message), signature);
    if (result == SAGE_ERROR_VERIFICATION_FAILED) {
        printf("Wrong message correctly rejected\n");
    }

    int http_ok = http_example(keypair);

    // Clean up
    sage_signature_free(signature);
    sage_keypair_free(keypair);

    // Clear sensitive data
    sage_secure_zero(private_key, sizeof(private_key));

    if (!http_ok) {
        return 1;
    }
    printf("\nFFI test completed successfully!\n");
    return 0;
}