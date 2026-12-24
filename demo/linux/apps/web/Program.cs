// A clean web app that uses compiled regexes, compiled expressions and JSON, like real services do.
using System.Linq.Expressions;
using System.Text.RegularExpressions;
var app = WebApplication.CreateBuilder(args).Build();
app.MapGet("/", (string? name) => new { hello = Regex.Replace(name ?? "world", "[^a-z]+", "", RegexOptions.Compiled) });
_ = app.RunAsync("http://127.0.0.1:" + args[1]);
using var client = new HttpClient();
for (int i = 0; i < 20; i++) await client.GetStringAsync($"http://127.0.0.1:{args[1]}/?name=user{i}");
var x = Expression.Parameter(typeof(int)); Expression.Lambda<Func<int, int>>(Expression.Add(x, x), x).Compile()(21);
// Written twice: the first pass loads whatever the snapshot code itself needs.
for (int pass = 0; pass < 2; pass++)
{
    var lines = AppDomain.CurrentDomain.GetAssemblies().Select(a => $"ASM|{a.GetName().Name}|{(a.IsDynamic ? "dynamic" : a.Location)}");
    File.WriteAllLines(args[0], lines.Prepend($"PROC|{Environment.ProcessId}|web-clean|{Environment.Version}|-"));
}
Thread.Sleep(Timeout.Infinite);
