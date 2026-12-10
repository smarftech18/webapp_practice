// =============================================================
// ステップ1 対策版
//   【対策1】パスワードは ASP.NET Core Identity の PasswordHasher で保存
//            （ソルト付き PBKDF2。意図的に計算を遅くしてある）
//   【対策2】ログにパスワードを出さない
//   【対策3】ID誤り・パスワード誤りで同じメッセージを返す
//   おまけ：/hash-demo で「単純なハッシュ」との違いを確認できる
// =============================================================
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

var hasher = new PasswordHasher<User>();
var usersFile = Path.Combine(app.Environment.ContentRootPath, "users.json");

// 初回起動時に alice / password123 を「ハッシュ化して」作成
if (!File.Exists(usersFile))
{
    var alice = new User("alice", "");
    SaveUsers(new() { alice with { PasswordHash = hasher.HashPassword(alice, "password123") } });
}

// ID が存在しないときにも同じだけ時間をかけるためのダミー（処理時間の差でIDの有無がばれるのを防ぐ）
var dummy = new User("", "");
var dummyHash = hasher.HashPassword(dummy, Guid.NewGuid().ToString());

List<User> LoadUsers() =>
    JsonSerializer.Deserialize<List<User>>(File.ReadAllText(usersFile)) ?? new();

void SaveUsers(List<User> users) =>
    File.WriteAllText(usersFile, JsonSerializer.Serialize(users, new JsonSerializerOptions { WriteIndented = true }));

app.MapGet("/", () => Results.Redirect("/login"));

// ---------- ログイン ----------
app.MapGet("/login", () => Html("ログイン", LoginForm("")));

app.MapPost("/login", async (HttpRequest req, ILogger<Program> logger) =>
{
    var form = await req.ReadFormAsync();
    string userId = form["userId"].ToString();
    string password = form["password"].ToString();

    var user = LoadUsers().FirstOrDefault(u => u.UserId == userId);

    // 【対策1】保存されたハッシュと照合（平文同士は比べない）
    bool ok;
    if (user is null)
    {
        hasher.VerifyHashedPassword(dummy, dummyHash, password); // 結果は使わない（時間合わせ）
        ok = false;
    }
    else
    {
        ok = hasher.VerifyHashedPassword(user, user.PasswordHash, password) != PasswordVerificationResult.Failed;
    }

    // 【対策2】ログには「誰が・成功か失敗か」だけ。パスワードは出さない
    logger.LogInformation("ログイン{Result} UserId={UserId} IP={Ip}",
        ok ? "成功" : "失敗", userId, req.HttpContext.Connection.RemoteIpAddress);

    // 【対策3】どちらが間違っていても同じメッセージ
    if (!ok)
        return Html("ログイン", LoginForm("IDまたはパスワードが正しくありません"));

    return Html("ようこそ", $"<p>ログイン成功：{Enc(userId)} さん</p><p><a href='/login'>戻る</a></p>");
});

// ---------- ユーザー登録 ----------
app.MapGet("/register", () => Html("ユーザー登録", RegisterForm("")));

app.MapPost("/register", async (HttpRequest req) =>
{
    var form = await req.ReadFormAsync();
    string userId = form["userId"].ToString();
    string password = form["password"].ToString();

    var users = LoadUsers();
    if (users.Any(u => u.UserId == userId))
        return Html("ユーザー登録", RegisterForm("そのIDは既に使われています"));

    var newUser = new User(userId, "");
    users.Add(newUser with { PasswordHash = hasher.HashPassword(newUser, password) });
    SaveUsers(users);

    return Html("登録完了", $"<p>{Enc(userId)} を登録しました。</p><p><a href='/login'>ログインへ</a></p>");
});

// ---------- おまけ：ハッシュの比較 ----------
app.MapGet("/hash-demo", () => Html("ハッシュの比較", DemoForm()));

app.MapPost("/hash-demo", async (HttpRequest req) =>
{
    var form = await req.ReadFormAsync();
    string pw = form["password"].ToString();

    string Sha256(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    var sw = System.Diagnostics.Stopwatch.StartNew();
    for (int i = 0; i < 100; i++) Sha256(pw);
    double shaMs = sw.Elapsed.TotalMilliseconds / 100;

    sw.Restart();
    string h1 = hasher.HashPassword(dummy, pw);
    double pbkdfMs = sw.Elapsed.TotalMilliseconds;
    string h2 = hasher.HashPassword(dummy, pw);

    return Html("ハッシュの比較", $"""
        {DemoForm()}
        <h2>① SHA-256 を1回（ダメな例）</h2>
        <p>1回目：<code>{Sha256(pw)}</code></p>
        <p>2回目：<code>{Sha256(pw)}</code></p>
        <p>1回あたり 約 {shaMs:F4} ミリ秒</p>
        <h2>② PasswordHasher（対策版）</h2>
        <p>1回目：<code>{Enc(h1)}</code></p>
        <p>2回目：<code>{Enc(h2)}</code></p>
        <p>1回あたり 約 {pbkdfMs:F1} ミリ秒</p>
        """);
});

app.Run();

// ---------- 画面部品 ----------
static string Enc(string s) => WebUtility.HtmlEncode(s);

static IResult Html(string title, string body) => Results.Content($$"""
    <!DOCTYPE html>
    <html lang="ja"><head><meta charset="utf-8"><title>{{title}}</title>
    <style>body{font-family:sans-serif;max-width:640px;margin:40px auto}
    input{display:block;width:100%;margin:4px 0 12px;padding:6px}
    code{word-break:break-all;background:#f3f3f3}
    .err{color:#c00}</style></head>
    <body><h1>{{title}}</h1>{{body}}</body></html>
    """, "text/html; charset=utf-8");

static string LoginForm(string error) => $"""
    <p class="err">{Enc(error)}</p>
    <form method="post" action="/login">
      ID<input name="userId">
      パスワード<input name="password" type="password">
      <button>ログイン</button>
    </form>
    <p><a href="/register">ユーザー登録</a> ／ <a href="/hash-demo">ハッシュの比較</a></p>
    """;

static string RegisterForm(string error) => $"""
    <p class="err">{Enc(error)}</p>
    <form method="post" action="/register">
      ID<input name="userId">
      パスワード<input name="password" type="password">
      <button>登録</button>
    </form>
    """;

static string DemoForm() => """
    <form method="post" action="/hash-demo">
      試すパスワード<input name="password" value="password123">
      <button>ハッシュ化してみる</button>
    </form>
    """;

record User(string UserId, string PasswordHash);
