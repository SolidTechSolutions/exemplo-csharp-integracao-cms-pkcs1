/**
 * [EN]    CAdES (CMS) signing example — PKCS#1 two-step flow (browser extension).
 *         Step 1 — Preparation: POST http://localhost:5092/api/cms/sign/preparation
 *         Step 2 — Finalization: POST http://localhost:5092/api/cms/sign/finalization
 *
 * [PT-BR] Exemplo de assinatura CAdES (CMS) — fluxo PKCS#1 em dois passos (extensão de navegador).
 *         Passo 1 — Preparação: POST http://localhost:5092/api/cms/sign/preparation
 *         Passo 2 — Finalização: POST http://localhost:5092/api/cms/sign/finalization
 */
using SolidSign.Examples;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient<CmsPkcs1Service>();
var app = builder.Build();

// ── Step 1: Preparation ─────────────────────────────────────────────────────
app.MapPost("/api/cms/sign/preparation", async (HttpRequest req, CmsPkcs1Service svc) =>
{
    var form = await req.ReadFormAsync();
    var documents = form.Files.GetFiles("document");
    string? G(string k) => form.TryGetValue(k, out var v) ? v.ToString() : null;

    var json = await svc.PrepareFormAsync(
        authorization: G("authorization")!, baseUrl: G("baseUrl")!,
        documents: documents,
        profile: G("profile"), hashAlgorithm: G("hashAlgorithm"), policyVersion: G("policyVersion"),
        signaturePackaging: G("signaturePackaging"),
        encapsulatedTimestampConfig: G("encapsulatedTimestampConfig"),
        documentInfoMetadata: G("documentInfoMetadata"));

    return json is not null
        ? Results.Content(json, "application/json")
        : Results.Problem("Preparation failed. Check logs.");
});

// ── Step 2: Finalization ────────────────────────────────────────────────────
app.MapPost("/api/cms/sign/finalization", async (HttpRequest req, CmsPkcs1Service svc) =>
{
    var form = await req.ReadFormAsync();
    string? G(string k) => form.TryGetValue(k, out var v) ? v.ToString() : null;
    var originalNames = form.TryGetValue("originalFileNames", out var names)
        ? names.ToList()!
        : null;

    var zip = await svc.FinalizeFormAsync(
        authorization: G("authorization")!, baseUrl: G("baseUrl")!,
        signedHashes: G("signedHashes")!, finalNonce: G("finalNonce")!,
        originalFileNames: originalNames);

    return zip is not null
        ? Results.File(zip, "application/zip", "signed_cms.zip")
        : Results.Problem("Finalization failed. Check logs.");
});

app.Run("http://0.0.0.0:5092");
