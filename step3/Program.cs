// =============================================================
// ステップ3：セッション固定攻撃とログアウトの落とし穴
//   ASP.NET Core の標準機能で、ログインを3通りに実装して比べる。
//
//   パターンA：Session に UserId を入れてログイン状態にする
//              → ログインしてもセッションIDが変わらない（セッション固定攻撃）
//   パターンB：標準の Cookie 認証（初期設定のまま）
//              → ログイン情報を暗号化して Cookie そのものに入れる方式。
//                サーバーは何も覚えていないので、ログアウトしても
//                コピーしておいた Cookie が期限まで使えてしまう
//   パターンC：Cookie 認証 ＋ SessionStore（サーバー側で保存）
//              → ログアウトでサーバー側から消えるので、コピーは使えない
//
//   ユーザー：alice / password123、bob / password456
// =============================================================
using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;

var builder = WebApplication.CreateBuilder(args);

// ---------- パターンA用：Session ----------
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(o =>
{
    o.Cookie.Name = "A_SESSION";
    o.Cookie.HttpOnly = true;
    o.Cookie.IsEssential = true;
    o.IdleTimeout = TimeSpan.FromMinutes(30);
});

// ---------- パターンB・C用：Cookie 認証 ----------
builder.Services.AddSingleton<MemoryTicketStore>();
builder.Services.AddAuthentication("B")
    .AddCookie("B", o =>
    {
        o.Cookie.Name = "B_AUTH";
        o.ExpireTimeSpan = TimeSpan.FromMinutes(30);
        o.SlidingExpiration = true;
    })
    .AddCookie("C", o =>
    {
        o.Cookie.Name = "C_AUTH";
        o.ExpireTimeSpan = TimeSpan.FromMinutes(30);
        o.SlidingExpiration = true;
    });
// パターンCだけ：ログイン情報をサーバー側（MemoryTicketStore）に保存する
builder.Services.AddOptions<CookieAuthenticationOptions>("C")
    .Configure<MemoryTicketStore>((o, store) => o.SessionStore = store);

var app = builder.Build();
app.UseSession();
app.UseAuthentication();

var hasher = new PasswordHasher<string>();
var users = new Dictionary<string, string>
{
    ["alice"] = hasher.HashPassword("alice", "password123"),
    ["bob"]   = hasher.HashPassword("bob", "password456"),
};
bool CheckPassword(string id, string pw) =>
    users.TryGetValue(id, out var h) && hasher.VerifyHashedPassword(id, h, pw) != PasswordVerificationResult.Failed;

app.MapGet("/", () => Html("ステップ3", """
    <ul>
      <li><a href="/a/login">パターンA：Session に UserId を入れる</a></li>
      <li><a href="/b/login">パターンB：標準の Cookie 認証（初期設定のまま）</a></li>
      <li><a href="/c/login">パターンC：Cookie 認証 ＋ サーバー側で保存</a></li>
      <li><a href="/c/store">（学習用）パターンCのサーバー側保存内容</a></li>
    </ul>
    <p>alice / password123、bob / password456</p>
    """));

// =============================================================
// パターンA：Session に UserId を入れる
// =============================================================
app.MapGet("/a/login", (HttpContext ctx) =>
{
    // ログイン前からセッションを使っている想定（例：ログイン後に戻る画面を覚えておく）
    ctx.Session.SetString("ReturnUrl", "/a/mypage");
    return Html("パターンA ログイン", LoginForm("/a/login", ""));
});

app.MapPost("/a/login", async (HttpContext ctx) =>
{
    var f = await ctx.Request.ReadFormAsync();
    string id = f["userId"].ToString();
    if (!CheckPassword(id, f["password"].ToString()))
        return Html("パターンA ログイン", LoginForm("/a/login", "IDまたはパスワードが正しくありません"));

    // 【問題】ログイン前と同じセッション（同じセッションID）に、ユーザーIDを書き込んでいるだけ
    ctx.Session.SetString("UserId", id);
    return Results.Redirect("/a/mypage");
});

app.MapGet("/a/mypage", (HttpContext ctx) =>
{
    var id = ctx.Session.GetString("UserId");
    if (id is null) return Results.Redirect("/a/login");
    return Html("パターンA マイページ", MyPage(id, "/a/logout", "A_SESSION", ctx.Request.Cookies["A_SESSION"]));
});

app.MapPost("/a/logout", (HttpContext ctx) =>
{
    ctx.Session.Clear();
    ctx.Response.Cookies.Delete("A_SESSION");
    return Results.Redirect("/a/login");
});

// =============================================================
// パターンB・C：Cookie 認証（違いは SessionStore の有無だけ）
// =============================================================
foreach (var (path, scheme, cookie) in new[] { ("b", "B", "B_AUTH"), ("c", "C", "C_AUTH") })
{
    var title = scheme == "B" ? "パターンB" : "パターンC";

    app.MapGet($"/{path}/login", () => Html($"{title} ログイン", LoginForm($"/{path}/login", "")));

    app.MapPost($"/{path}/login", async (HttpContext ctx) =>
    {
        var f = await ctx.Request.ReadFormAsync();
        string id = f["userId"].ToString();
        if (!CheckPassword(id, f["password"].ToString()))
            return Html($"{title} ログイン", LoginForm($"/{path}/login", "IDまたはパスワードが正しくありません"));

        // ログイン成功：新しい認証 Cookie を発行する（ログイン前の Cookie は使わない）
        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, id) }, scheme));
        await ctx.SignInAsync(scheme, principal);
        return Results.Redirect($"/{path}/mypage");
    });

    app.MapGet($"/{path}/mypage", async (HttpContext ctx) =>
    {
        var r = await ctx.AuthenticateAsync(scheme);
        if (!r.Succeeded) return Results.Redirect($"/{path}/login");
        return Html($"{title} マイページ", MyPage(r.Principal!.Identity!.Name!, $"/{path}/logout", cookie, ctx.Request.Cookies[cookie]));
    });

    app.MapPost($"/{path}/logout", async (HttpContext ctx) =>
    {
        // B：ブラウザの Cookie を消すだけ（サーバーには消すものがない）
        // C：ブラウザの Cookie を消し、サーバー側の保存内容も消す
        await ctx.SignOutAsync(scheme);
        return Results.Redirect($"/{path}/login");
    });
}

// 学習用：パターンCでサーバーが保存している内容（本番には絶対に作らない）
app.MapGet("/c/store", (MemoryTicketStore store) =>
{
    var rows = string.Join("", store.Items.Select(kv =>
        $"<tr><td><code>{Enc(kv.Key)}</code></td><td>{Enc(kv.Value.Principal.Identity?.Name ?? "")}</td></tr>"));
    return Html("パターンC サーバー側の保存内容", $"<table><tr><th>キー</th><th>ユーザー</th></tr>{rows}</table>");
});

app.Run();

// ---------- 画面部品 ----------
static string Enc(string s) => WebUtility.HtmlEncode(s);

static IResult Html(string title, string body) => Results.Content($$"""
    <!DOCTYPE html>
    <html lang="ja"><head><meta charset="utf-8"><title>{{title}}</title>
    <style>body{font-family:sans-serif;max-width:720px;margin:24px auto}
    input{display:block;width:100%;margin:4px 0 12px;padding:6px}
    table{border-collapse:collapse} td,th{border:1px solid #ccc;padding:4px 8px}
    code{word-break:break-all;background:#f3f3f3} .err{color:#c00}</style></head>
    <body><p><a href="/">← パターン一覧</a></p><h1>{{title}}</h1>{{body}}</body></html>
    """, "text/html; charset=utf-8");

static string LoginForm(string action, string error) => $"""
    <p class="err">{Enc(error)}</p>
    <form method="post" action="{action}">
      ID<input name="userId">
      パスワード<input name="password" type="password">
      <button>ログイン</button>
    </form>
    """;

static string MyPage(string userId, string logoutPath, string cookieName, string? cookieValue) => $"""
    <p><b>{Enc(userId)}</b> さんとしてログイン中です。</p>
    <p>Cookie「{cookieName}」の長さ：{cookieValue?.Length ?? 0} 文字</p>
    <form method="post" action="{logoutPath}"><button>ログアウト</button></form>
    """;

// ---------- パターンC用：サーバー側の保存場所（本番ではDBやRedisなど） ----------
class MemoryTicketStore : ITicketStore
{
    public ConcurrentDictionary<string, AuthenticationTicket> Items { get; } = new();

    public Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        var key = Guid.NewGuid().ToString();
        Items[key] = ticket;
        return Task.FromResult(key);   // Cookie にはこのキーだけが入る
    }
    public Task RenewAsync(string key, AuthenticationTicket ticket) { Items[key] = ticket; return Task.CompletedTask; }
    public Task<AuthenticationTicket?> RetrieveAsync(string key) =>
        Task.FromResult(Items.TryGetValue(key, out var t) ? t : null);
    public Task RemoveAsync(string key) { Items.TryRemove(key, out _); return Task.CompletedTask; }
}
