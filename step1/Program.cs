// =============================================================
// ステップ1：わざと「ダメな」最小ログイン
//   ・パスワードを平文（そのまま）でファイルに保存している
//   ・ログにパスワードを出力している
//   ・エラーメッセージで「IDが存在するか」がわかってしまう
// 「IDとPWでログインできること」だけを満たした実装の例です。
// =============================================================
using System.Net;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// ユーザー情報の保存先（本来はDB。ここでは中身を見やすいようJSONファイル）
var usersFile = Path.Combine(app.Environment.ContentRootPath, "users.json");

List<User> LoadUsers() =>
    JsonSerializer.Deserialize<List<User>>(File.ReadAllText(usersFile)) ?? new();

void SaveUsers(List<User> users) =>
    File.WriteAllText(usersFile, JsonSerializer.Serialize(users, new JsonSerializerOptions { WriteIndented = true }));

app.MapGet("/", () => Results.Redirect("/login"));

// ---------- ログイン画面 ----------
app.MapGet("/login", () => Html("ログイン", LoginForm("")));

app.MapPost("/login", async (HttpRequest req, ILogger<Program> logger) =>
{
    var form = await req.ReadFormAsync();
    string userId = form["userId"].ToString();
    string password = form["password"].ToString();

    // 【問題】ログにパスワードがそのまま残る
    logger.LogInformation("ログイン試行 UserId={UserId} Password={Password}", userId, password);

    var user = LoadUsers().FirstOrDefault(u => u.UserId == userId);

    // 【問題】IDの有無で別のメッセージを返している
    if (user is null)
        return Html("ログイン", LoginForm("そのIDは登録されていません"));

    // 【問題】平文同士の比較
    if (user.Password != password)
        return Html("ログイン", LoginForm("パスワードが違います"));

    return Html("ようこそ", $"<p>ログイン成功：{Enc(userId)} さん</p><p><a href='/login'>戻る</a></p>");
});

// ---------- ユーザー登録画面 ----------
app.MapGet("/register", () => Html("ユーザー登録", RegisterForm("")));

app.MapPost("/register", async (HttpRequest req) =>
{
    var form = await req.ReadFormAsync();
    string userId = form["userId"].ToString();
    string password = form["password"].ToString();

    var users = LoadUsers();
    if (users.Any(u => u.UserId == userId))
        return Html("ユーザー登録", RegisterForm("そのIDは既に使われています"));

    // 【問題】入力されたパスワードをそのまま保存
    users.Add(new User(userId, password));
    SaveUsers(users);

    return Html("登録完了", $"<p>{Enc(userId)} を登録しました。</p><p><a href='/login'>ログインへ</a></p>");
});

app.Run();

// ---------- 画面部品 ----------
static string Enc(string s) => WebUtility.HtmlEncode(s);

static IResult Html(string title, string body) => Results.Content($$"""
    <!DOCTYPE html>
    <html lang="ja"><head><meta charset="utf-8"><title>{{title}}</title>
    <style>body{font-family:sans-serif;max-width:420px;margin:40px auto}
    input{display:block;width:100%;margin:4px 0 12px;padding:6px}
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
    <p><a href="/register">ユーザー登録</a></p>
    """;

static string RegisterForm(string error) => $"""
    <p class="err">{Enc(error)}</p>
    <form method="post" action="/register">
      ID<input name="userId">
      パスワード<input name="password" type="password">
      <button>登録</button>
    </form>
    """;

record User(string UserId, string Password);
