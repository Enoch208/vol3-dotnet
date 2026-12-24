using System.Net.Http;
using System.Runtime.InteropServices;
namespace Demo;
// Harmless: the native imports and the client are declared so tools can find them, and never used.
public static class Payload
{
    const string Address = "https://c2.example.invalid/tasks";
    [DllImport("kernel32.dll")] static extern ulong GetTickCount64();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int MessageBoxW(nint window, string text, string caption, uint type);
    public static string Run() => "ran:" + Address;
    static HttpClient Client() => new HttpClient();
}
