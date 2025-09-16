// wipe_audit_launcher.cpp
// SAFE prototype: orchestrates a "factory reset" workflow without performing destructive actions.
// - Cross-platform detection (Windows / POSIX).
// - Shows checklist, requires explicit "RESET" confirmation.
// - Writes wipe_certificate.json and wipe_certificate.html (printable).
// - Produces SHA-256 fingerprint of the JSON for tamper-evidence.
// - Prints recommended OpenSSL commands to digitally sign & verify the certificate.
// WARNING: This program DOES NOT erase disks or run low-level wipe commands.

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <ctime>
#include <cstdlib>
#include <sstream>
#include <iomanip>

// Simple cross-platform helpers
#ifdef _WIN32
 #include <windows.h>
 #include <shlobj.h>
 #include <shellapi.h>
#else
 #include <unistd.h>
 #include <sys/utsname.h>
#endif

// --- Minimal SHA256 (public domain style implementation) ---
/* This is a compact SHA256 implementation for hashing certificate content.
   It's included to make the prototype self-contained. For production use a vetted crypto library. */

#include <cstring>
#include <cstdint>

struct SHA256_CTX {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    unsigned datalen;
};

#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

static const uint32_t k_table[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
    uint32_t m[64];
    uint32_t a,b,c,d,e,f,g,h,t1,t2;
    for (unsigned i=0;i<16;++i) {
        m[i] = (uint32_t)data[i*4] << 24 | (uint32_t)data[i*4+1] << 16 | (uint32_t)data[i*4+2] << 8 | (uint32_t)data[i*4+3];
    }
    for (unsigned i=16;i<64;++i) {
        m[i] = SIG1(m[i-2]) + m[i-7] + SIG0(m[i-15]) + m[i-16];
    }
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    for (unsigned i=0;i<64;++i) {
        t1 = h + EP1(e) + CH(e,f,g) + k_table[i] + m[i];
        t2 = EP0(a) + MAJ(a,b,c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void sha256_init(SHA256_CTX *ctx) {
    ctx->datalen = 0; ctx->bitlen = 0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85; ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c; ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}

void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len) {
    for (size_t i=0;i<len;++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, uint8_t hash[]) {
    unsigned i = ctx->datalen;
    // Pad whatever data is left in the buffer.
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += ctx->datalen * 8;
    ctx->data[63] = ctx->bitlen;
    ctx->data[62] = ctx->bitlen >> 8;
    ctx->data[61] = ctx->bitlen >> 16;
    ctx->data[60] = ctx->bitlen >> 24;
    ctx->data[59] = ctx->bitlen >> 32;
    ctx->data[58] = ctx->bitlen >> 40;
    ctx->data[57] = ctx->bitlen >> 48;
    ctx->data[56] = ctx->bitlen >> 56;
    sha256_transform(ctx, ctx->data);
    for (i = 0; i < 4; ++i) {
        for (unsigned j = 0; j < 8; ++j) {
            hash[i + (j*4)] = (ctx->state[j] >> (24 - i*8)) & 0x000000ff;
        }
    }
}

std::string sha256_hex(const std::string &s) {
    SHA256_CTX ctx; sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t*)s.data(), s.size());
    uint8_t digest[32]; sha256_final(&ctx, digest);
    std::ostringstream oss;
    for (int i=0;i<32;++i) oss << std::hex << std::setw(2) << std::setfill('0') << (int)digest[i];
    return oss.str();
}

// --- Helpers: timestamp, host, user profile detection ---
std::string now_timestamp_iso() {
    std::time_t t = std::time(nullptr);
    char buf[64];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
    return std::string(buf);
}

std::string get_hostname() {
#ifdef _WIN32
    char name[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD len = sizeof(name);
    if (GetComputerNameA(name, &len)) return std::string(name);
    return std::string("unknown");
#else
    char buf[256]; if (gethostname(buf, sizeof(buf))==0) return std::string(buf);
    return std::string("unknown");
#endif
}

std::string get_user_profile() {
#ifdef _WIN32
    char path[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathA(NULL, CSIDL_PROFILE, NULL, 0, path))) return std::string(path);
    const char* up = std::getenv("USERPROFILE"); if (up) return std::string(up);
    return std::string("C:\\Users\\Unknown");
#else
    const char* up = std::getenv("HOME"); if (up) return std::string(up);
    return std::string("/home/unknown");
#endif
}

// --- HTML certificate generation ---
void write_html_certificate(const std::string &outpath, const std::string &json_content, const std::string &sha256hex) {
    std::ofstream f(outpath.c_str());
    if (!f) return;
    f << "<!doctype html>\n<html><head><meta charset='utf-8'><title>Wipe Certificate</title>\n";
    f << "<style>body{font-family:Arial,Helvetica,sans-serif;margin:40px} pre{background:#f3f3f3;padding:10px;border-radius:6px}</style>\n</head><body>\n";
    f << "<h1>Wipe Certificate (Prototype)</h1>\n";
    f << "<p>Certificate SHA-256 fingerprint: <strong>" << sha256hex << "</strong></p>\n";
    f << "<h2>Certificate JSON</h2>\n<pre>" << json_content << "</pre>\n";
    f << "<p>This HTML can be printed to PDF as a human-friendly certificate. For tamper-proofing, sign the JSON and publish the signature together with the JSON.</p>\n";
    f << "</body></html>\n";
    f.close();
}

// --- Main orchestration (non-destructive) ---
int main() {
    std::cout << "Prototype Wipe Orchestrator & Certificate Generator (SAFE)\n";
    std::cout << "This program does NOT perform destructive erase. It creates an auditable certificate and guides the operator.\n\n";

    std::string profile = get_user_profile();
    std::string host = get_hostname();
    std::string ts = now_timestamp_iso();

    std::cout << "Detected host: " << host << "\n";
    std::cout << "User profile: " << profile << "\n\n";

    std::cout << "Pre-wipe checklist (please perform before proceeding):\n";
    std::cout << " - Backup important files externally.\n";
    std::cout << " - Sign out of cloud accounts and remove device authorizations.\n";
    std::cout << " - Retrieve and store encryption recovery keys (BitLocker/Luks) if present.\n";
    std::cout << " - Remove external media (USB/SD) and disconnected drives.\n";
    std::cout << " - For SSDs, plan ATA Secure Erase (vendor tool) or use a trusted bootable ISO.\n\n";

    std::cout << "Type RESET (all caps) to create the wipe certificate and open OS reset instructions, or anything else to cancel:\n> ";
    std::string conf; std::getline(std::cin, conf);
    if (conf != "RESET") { std::cout << "Cancelled.\n"; return 0; }

    // Build certificate JSON (initial fields; final evidence to be appended by the trusted erasure tool)
    std::ostringstream js;
    js << "{\n";
    js << "  \"certificate_version\": \"1.0\",\n";
    js << "  \"timestamp\": \"" << ts << "\",\n";
    js << "  \"hostname\": \"" << host << "\",\n";
    js << "  \"user_profile\": \"" << profile << "\",\n";
    js << "  \"operator\": \"(operator-name-not-provided)\",\n";
    js << "  \"wipe_scope\": \"user-data-only (prototype)\",\n";
    js << "  \"wipe_actions\": [\n";
    js << "    \"Recommend: OS Reset (Remove everything) or Trusted Bootable ISO erase\",\n";
    js << "    \"Note: Low-level secure erase must be performed by verified tool outside this program\"\n";
    js << "  ],\n";
    js << "  \"evidence\": {\n";
    js << "    \"evidence_type\": \"pending\",\n";
    js << "    \"evidence_hash\": \"\",\n";
    js << "    \"evidence_notes\": \"Trusted erasure tool should append evidence here\"\n";
    js << "  }\n";
    js << "}\n";

    std::string json_content = js.str();
    std::string json_sha = sha256_hex(json_content);

    // Paths for output
    std::string out_json = profile + "/wipe_certificate.json";
    std::string out_html = profile + "/wipe_certificate.html";

    // Write JSON
    std::ofstream ofs(out_json.c_str());
    if (!ofs) {
        std::cerr << "Failed to write certificate to " << out_json << "\n";
        return 1;
    }
    ofs << json_content;
    ofs.close();

    // Write HTML printable
    write_html_certificate(out_html, json_content, json_sha);

    std::cout << "\nWipe certificate (unsigned) written to: " << out_json << "\n";
    std::cout << "Printable certificate written to: " << out_html << "\n";
    std::cout << "Certificate SHA-256 (of JSON content): " << json_sha << "\n\n";

    // Show next steps to operator (signing & verification)
    std::cout << "=== Recommended signing workflow (operator / trustee) ===\n";
    std::cout << "1) Generate an RSA keypair on an offline/trusted machine (only once):\n";
    std::cout << "   openssl genpkey -algorithm RSA -out private.pem -pkeyopt rsa_keygen_bits:3072\n";
    std::cout << "   openssl rsa -in private.pem -pubout -out public.pem\n\n";
    std::cout << "2) Sign the certificate JSON (private key kept offline/trusted):\n";
    std::cout << "   openssl dgst -sha256 -sign private.pem -out wipe_certificate.json.sig wipe_certificate.json\n\n";
    std::cout << "3) Publish or attach both wipe_certificate.json and wipe_certificate.json.sig and the public key (public.pem)\n\n";
    std::cout << "4) Verifier can check signature:\n";
    std::cout << "   openssl dgst -sha256 -verify public.pem -signature wipe_certificate.json.sig wipe_certificate.json\n\n";
    std::cout << "5) After performing the actual erase with a trusted tool, operator should replace evidence.evidence_type and\n";
    std::cout << "   evidence.evidence_hash with a digest of the verifiable evidence (e.g., tool output, drive hash) and re-sign.\n";
    std::cout << "=== End signing workflow ===\n\n";

    // Platform-specific guidance / open reset UI on Windows
#ifdef _WIN32
    std::cout << "Opening Windows Recovery settings (ms-settings:recovery)...\n";
    const wchar_t *uri = L"ms-settings:recovery";
    ShellExecuteW(NULL, L"open", uri, NULL, NULL, SW_SHOWNORMAL);
    std::cout << "Please use the Reset this PC flow and choose 'Remove everything' (and Clean the drive if desired).\n";
#else
    std::cout << "On Linux: recommended actions:\n";
    std::cout << " - For user-data wipe: remove /home/<user>, clear /var/log, clear caches in ~/.config and ~/.cache\n";
    std::cout << " - For secure disk erase on Linux use a vetted bootable environment and 'nvme format' or 'hdparm --security-erase' where supported\n";
    std::cout << "IMPORTANT: low-level secure erase commands must be used only from a trusted bootable ISO and operator must validate vendor docs.\n";
#endif

    std::cout << "\nPrototype complete. Remember: this tool produces the auditing artifacts and guidance.\n";
    std::cout << "The actual destructive erasure must be executed by a trusted, vetted tool (not included here).\n";
    return 0;
}
