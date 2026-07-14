using System.IO.Compression;
using System.Text.Json;

namespace SolidSign.Examples;

/// <summary>
/// [EN]    CAdES (CMS) signing — PKCS#1 two-step flow (browser extension / external key).
///         Step 1: /sign-preparation → returns hash list + finalNonce.
///         Step 2: /sign-finalization → receives signed hashes, returns CMS ZIP.
/// [PT-BR] Assinatura CAdES (CMS) — fluxo PKCS#1 em dois passos (extensão de navegador / chave externa).
///         Passo 1: /sign-preparation → retorna lista de hashes + finalNonce.
///         Passo 2: /sign-finalization → recebe hashes assinados, retorna ZIP com arquivos CMS.
/// </summary>
public class CmsPkcs1Service(IConfiguration cfg, HttpClient http)
{
    private string BaseUrl   => cfg["SolidSign:Api:BaseUrl"]!.TrimEnd('/');
    private string Auth      => cfg["SolidSign:Api:Authorization"]!;
    private string Profile   => cfg["SolidSign:Sig:Profile"] ?? "ADRB";
    private string HashAlg   => cfg["SolidSign:Sig:HashAlgorithm"] ?? "SHA256";
    private string PolicyVer => cfg["SolidSign:Sig:PolicyVersion"] ?? "";
    private string Packaging => cfg["SolidSign:Sig:SignaturePackaging"] ?? "ENVELOPING";

    // ── Step 1: Preparation ───────────────────────────────────────────────────

    public async Task<string?> PrepareAsync(IEnumerable<string> filePaths, string authorization, string baseUrl)
    {
        using var form = BuildForm(filePaths);
        form.Add(new StringContent(Profile),   "profile");
        form.Add(new StringContent(HashAlg),   "hashAlgorithm");
        form.Add(new StringContent(Packaging), "signaturePackaging");
        if (!string.IsNullOrWhiteSpace(PolicyVer)) form.Add(new StringContent(PolicyVer), "policyVersion");

        var req = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl.TrimEnd('/')}/solidsign/dsig/cms/pkcs1/sign-preparation") { Content = form };
        req.Headers.TryAddWithoutValidation("Authorization", authorization);
        var resp = await http.SendAsync(req);
        if (!resp.IsSuccessStatusCode) { Console.Error.WriteLine($"SolidSign error {(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync()}"); return null; }
        return await resp.Content.ReadAsStringAsync();
    }

    public async Task<string?> PrepareFormAsync(
        string authorization, string baseUrl,
        IEnumerable<IFormFile> documents,
        string? profile, string? hashAlgorithm, string? policyVersion,
        string? signaturePackaging,
        string? encapsulatedTimestampConfig = null,
        string? documentInfoMetadata = null)
    {
        using var form = new MultipartFormDataContent();
        int i = 0;
        foreach (var d in documents) { var ms = new MemoryStream(); await d.CopyToAsync(ms); ms.Position = 0; form.Add(new StreamContent(ms), $"document[{i++}]", d.FileName); }
        void Add(string? v, string k) { if (!string.IsNullOrWhiteSpace(v)) form.Add(new StringContent(v), k); }
        Add(profile, "profile"); Add(hashAlgorithm, "hashAlgorithm"); Add(policyVersion, "policyVersion");
        Add(signaturePackaging, "signaturePackaging");
        Add(encapsulatedTimestampConfig, "encapsulatedTimestampConfig");
        Add(documentInfoMetadata, "documentInfoMetadata");

        var req = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl.TrimEnd('/')}/solidsign/dsig/cms/pkcs1/sign-preparation") { Content = form };
        req.Headers.TryAddWithoutValidation("Authorization", authorization);
        var resp = await http.SendAsync(req);
        if (!resp.IsSuccessStatusCode) { Console.Error.WriteLine($"SolidSign error {(int)resp.StatusCode}"); return null; }
        return await resp.Content.ReadAsStringAsync();
    }

    // ── Step 2: Finalization ──────────────────────────────────────────────────

    public async Task<byte[]?> FinalizeFormAsync(
        string authorization, string baseUrl,
        string signedHashes, string finalNonce,
        IEnumerable<string>? originalFileNames = null)
    {
        using var form = new MultipartFormDataContent();
        form.Add(new StringContent(signedHashes), "signedHashes");
        form.Add(new StringContent(finalNonce),   "finalNonce");

        var req = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl.TrimEnd('/')}/solidsign/dsig/cms/pkcs1/sign-finalization") { Content = form };
        req.Headers.TryAddWithoutValidation("Authorization", authorization);
        var resp = await http.SendAsync(req);
        if (!resp.IsSuccessStatusCode) { Console.Error.WriteLine($"SolidSign error {(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync()}"); return null; }

        var signResp = JsonSerializer.Deserialize<SignResponse>(await resp.Content.ReadAsStringAsync(), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        var names = originalFileNames?.ToList() ?? signResp!.Documents.Select((_, i) => $"document_{i}").ToList<string?>();
        return await DownloadAndZipAsync(signResp!, names, authorization);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static MultipartFormDataContent BuildForm(IEnumerable<string> filePaths)
    {
        var form = new MultipartFormDataContent();
        int i = 0;
        foreach (var fp in filePaths) form.Add(new StreamContent(File.OpenRead(fp)), $"document[{i++}]", Path.GetFileName(fp));
        return form;
    }

    private async Task<byte[]> DownloadAndZipAsync(SignResponse signResp, List<string?> originalNames, string auth)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            for (int i = 0; i < signResp.Documents.Count; i++)
            {
                var href = signResp.Documents[i].HalLinks?.Self?.Href
                        ?? signResp.Documents[i].Links?.FirstOrDefault(l => l.Rel == "self")?.Href;
                if (href is null) continue;
                var dlReq = new HttpRequestMessage(HttpMethod.Get, href);
                dlReq.Headers.TryAddWithoutValidation("Authorization", auth);
                var dlResp = await http.SendAsync(dlReq);
                if (!dlResp.IsSuccessStatusCode) continue;
                var entry = archive.CreateEntry($"signed_{originalNames[i]}");
                await using var entryStream = entry.Open();
                await (await dlResp.Content.ReadAsStreamAsync()).CopyToAsync(entryStream);
            }
        }
        return ms.ToArray();
    }
}
