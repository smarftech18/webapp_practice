// =============================================================
// ステップ2：セッションと Cookie
//   ログイン状態を「セッション」で保持する仕組みを、あえて自前で実装している。
//   /settings で次の設定を切り替えて、挙動の違いを観察する。
//     ・セッションIDの作り方（連番 ／ ランダム）
//     ・Cookie の属性（HttpOnly / Secure / SameSite / 有効期限）
//     ・無操作タイムアウト
//   初期状態はわざと「ダメな設定」（連番・HttpOnly なし）にしてある。
//
//   ユーザー：alice / password123、bob / password456
// =============================================================
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// ---------- ユーザー（ステップ1の対策版と同じくハッシュで保持） ----------
var hasher = new PasswordHasher<string>();
var users = new Dictionary<string, string>
{
    ["alice"] = hasher.HashPassword("alice", "password123"),
    ["bob"]   = hasher.HashPassword("bob", "password456"),
};
var dummyHash = hasher.HashPassword("", Guid.NewGuid().ToString());

// ---------- セッション（サーバー側の保管庫） ----------
// キー：セッションID、値：誰がいつログインしたか
var sessions = new ConcurrentDictionary<string, Session>();
var settings = new Settings();
int sequence = 0;

const string CookieName = "SID";

string NewSessionId() => settings.SequentialId
    ? Interlocked.Increment(ref sequence).ToString()                 // 【問題】推測できる
    : Convert.ToHexString(RandomNumberGenerator.GetBytes(32));       // 推測できない（256ビットの乱数）

// リクエストの Cookie からセッションを探す。期限切れなら破棄する
Session? CurrentSession(HttpContext ctx)
{
    var sid = ctx.Request.Cookies[CookieName];
    if (sid is null || !sessions.TryGetValue(sid, out var s)) return null;

    if (DateTime.Now - s.LastAccessAt > TimeSpan.FromSeconds(settings.IdleTimeoutSeconds))
    {
        sessions.TryRemove(sid, out _);   // 無操作タイムアウト
        return null;
    }
    s.LastAccessAt = DateTime.Now;
    return s;
}

app.MapGet("/", () => Results.Redirect("/mypage"));

// ---------- ログイン ----------
app.MapGet("/login", (HttpContext ctx) => Html(ctx, "ログイン", LoginForm("")));

app.MapPost("/login", async (HttpContext ctx, ILogger<Program> logger) =>
{
    var form = await ctx.Request.ReadFormAsync();
    string userId = form["userId"].ToString();
    string password = form["password"].ToString();

    bool ok;
    if (!users.TryGetValue(userId, out var hash))
    {
        hasher.VerifyHashedPassword("", dummyHash, password);
        ok = false;
    }
    else
    {
        ok = hasher.VerifyHashedPassword(userId, hash, password) != PasswordVerificationResult.Failed;
    }
    logger.LogInformation("ログイン{Result} UserId={UserId}", ok ? "成功" : "失敗", userId);

    if (!ok) return Html(ctx, "ログイン", LoginForm("IDまたはパスワードが正しくありません"));

    // ログイン成功：サーバー側にセッションを作り、そのIDだけを Cookie でブラウザに渡す
    var sid = NewSessionId();
    sessions[sid] = new Session(userId, DateTime.Now) { LastAccessAt = DateTime.Now };

    ctx.Response.Cookies.Append(CookieName, sid, new CookieOptions
    {
        HttpOnly = settings.HttpOnly,
        Secure = settings.Secure,
        SameSite = settings.SameSite,
        Path = "/",
        // Expires を付けない ＝ ブラウザを閉じると消える Cookie（セッションCookie）
        Expires = settings.Persistent ? DateTimeOffset.Now.AddDays(30) : null,
    });
    return Results.Redirect("/mypage");
});

// ---------- ログインが必要なページ ----------
app.MapGet("/mypage", (HttpContext ctx) =>
{
    var s = CurrentSession(ctx);
    if (s is null) return Results.Redirect("/login");

    return Html(ctx, "マイページ", $"""
        <p><b>{Enc(s.UserId)}</b> さんとしてログイン中です。</p>
        <p>ログイン日時：{s.CreatedAt:HH:mm:ss}</p>
        <h2>JavaScript から Cookie を読んでみる</h2>
        <p>悪意のあるスクリプトが画面に埋め込まれた（XSS）と想定した実験です。</p>
        <button onclick="document.getElementById('out').textContent = 'document.cookie = ' + JSON.stringify(document.cookie)">document.cookie を表示</button>
        <pre id="out"></pre>
        <form method="post" action="/logout"><button>ログアウト</button></form>
        """);
});

// ---------- ログアウト ----------
app.MapPost("/logout", (HttpContext ctx) =>
{
    var sid = ctx.Request.Cookies[CookieName];
    if (sid is not null) sessions.TryRemove(sid, out _);   // サーバー側のセッションを破棄
    ctx.Response.Cookies.Delete(CookieName);                // ブラウザ側の Cookie も削除
    return Results.Redirect("/login");
});

// ---------- 学習用：サーバーが持っているセッションの一覧（本番には絶対に作らない） ----------
app.MapGet("/sessions", (HttpContext ctx) =>
{
    var rows = string.Join("", sessions.Select(kv => $"""
        <tr><td><code>{Enc(kv.Key)}</code></td><td>{Enc(kv.Value.UserId)}</td>
        <td>{kv.Value.CreatedAt:HH:mm:ss}</td><td>{kv.Value.LastAccessAt:HH:mm:ss}</td></tr>
        """));
    return Html(ctx, "サーバー側のセッション一覧", $"""
        <p>サーバーのメモリ上にある「セッションID → ユーザー」の対応表です。</p>
        <table><tr><th>セッションID</th><th>ユーザー</th><th>ログイン</th><th>最終アクセス</th></tr>{rows}</table>
        """);
});

// ---------- 設定の切り替え ----------
app.MapGet("/settings", (HttpContext ctx) => Html(ctx, "設定", SettingsForm(settings, "")));

app.MapPost("/settings", async (HttpContext ctx) =>
{
    var f = await ctx.Request.ReadFormAsync();
    settings.SequentialId = f["idMode"] == "sequential";
    settings.HttpOnly = f.ContainsKey("httpOnly");
    settings.Secure = f.ContainsKey("secure");
    settings.Persistent = f.ContainsKey("persistent");
    settings.SameSite = Enum.Parse<SameSiteMode>(f["sameSite"].ToString());
    settings.IdleTimeoutSeconds = int.TryParse(f["timeout"], out var t) && t > 0 ? t : 60;
    return Html(ctx, "設定", SettingsForm(settings, "保存しました。次にログインしたときから反映されます。"));
});

app.Run();

// ---------- 画面部品 ----------
static string Enc(string s) => WebUtility.HtmlEncode(s);

static IResult Html(HttpContext ctx, string title, string body) => Results.Content($$"""
    <!DOCTYPE html>
    <html lang="ja"><head><meta charset="utf-8"><title>{{title}}</title>
    <style>body{font-family:sans-serif;max-width:720px;margin:24px auto}
    nav a{margin-right:12px} input[type=text],input[type=password],input[type=number]{display:block;width:100%;margin:4px 0 12px;padding:6px}
    table{border-collapse:collapse} td,th{border:1px solid #ccc;padding:4px 8px}
    code,pre{word-break:break-all;white-space:pre-wrap;background:#f3f3f3}
    .err{color:#c00} .ok{color:#070} fieldset{margin-bottom:12px}</style></head>
    <body>
    <nav><a href="/mypage">マイページ</a><a href="/login">ログイン</a><a href="/sessions">セッション一覧</a><a href="/settings">設定</a></nav>
    <h1>{{title}}</h1>{{body}}</body></html>
    """, "text/html; charset=utf-8");

static string LoginForm(string error) => $"""
    <p class="err">{Enc(error)}</p>
    <form method="post" action="/login">
      ID<input type="text" name="userId">
      パスワード<input type="password" name="password">
      <button>ログイン</button>
    </form>
    <p>alice / password123、bob / password456</p>
    """;

static string SettingsForm(Settings s, string msg)
{
    string C(bool b) => b ? "checked" : "";
    string S(SameSiteMode m) => s.SameSite == m ? "selected" : "";
    return $"""
        <p class="ok">{msg}</p>
        <form method="post" action="/settings">
          <fieldset><legend>セッションIDの作り方</legend>
            <label><input type="radio" name="idMode" value="sequential" {C(s.SequentialId)}> 連番（1, 2, 3 …）</label><br>
            <label><input type="radio" name="idMode" value="random" {C(!s.SequentialId)}> ランダム（推測できない）</label>
          </fieldset>
          <fieldset><legend>Cookie の属性</legend>
            <label><input type="checkbox" name="httpOnly" {C(s.HttpOnly)}> HttpOnly（JavaScript から読めなくする）</label><br>
            <label><input type="checkbox" name="secure" {C(s.Secure)}> Secure（HTTPS のときだけ送る）</label><br>
            <label><input type="checkbox" name="persistent" {C(s.Persistent)}> 有効期限を付ける（30日間。ブラウザを閉じても残る）</label><br>
            SameSite <select name="sameSite">
              <option {S(SameSiteMode.Strict)}>Strict</option>
              <option {S(SameSiteMode.Lax)}>Lax</option>
              <option {S(SameSiteMode.None)}>None</option>
            </select>
          </fieldset>
          <fieldset><legend>無操作タイムアウト（秒）</legend>
            <input type="number" name="timeout" value="{s.IdleTimeoutSeconds}">
          </fieldset>
          <button>保存</button>
        </form>
        """;
}

record Session(string UserId, DateTime CreatedAt)
{
    public DateTime LastAccessAt { get; set; }
}

class Settings
{
    public bool SequentialId { get; set; } = true;   // 初期値はわざと「ダメ」
    public bool HttpOnly { get; set; } = false;      // 初期値はわざと「ダメ」
    public bool Secure { get; set; } = false;
    public bool Persistent { get; set; } = false;
    public SameSiteMode SameSite { get; set; } = SameSiteMode.Lax;
    public int IdleTimeoutSeconds { get; set; } = 600;
}
