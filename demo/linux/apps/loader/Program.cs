// Loads a harmless assembly in one of several ways, records the truth, then waits for a RAM capture.
using System.Runtime.Loader;
using System.Security.Cryptography;
string mode = args[0], file = args[1], truth = args[2];
byte[] bytes = File.ReadAllBytes(file);
var context = mode == "collectible" ? new AssemblyLoadContext("plugin", isCollectible: true) : AssemblyLoadContext.Default;
if (mode == "deleted")
{
    string copy = Path.Combine(Path.GetTempPath(), "Dropped.dll");
    File.WriteAllBytes(copy, bytes);
    context.LoadFromAssemblyPath(copy).GetType("Demo.Payload")!.GetMethod("Run")!.Invoke(null, null);
    File.Delete(copy);
}
else if (mode != "clean")
{
    context.LoadFromStream(new MemoryStream(bytes)).GetType("Demo.Payload")!.GetMethod("Run")!.Invoke(null, null);
}
// Written twice: the first pass loads whatever the snapshot code itself needs.
for (int pass = 0; pass < 2; pass++)
{
    var lines = AppDomain.CurrentDomain.GetAssemblies().Select(a => $"ASM|{a.GetName().Name}|{(a.IsDynamic ? "dynamic" : a.Location)}");
    File.WriteAllLines(truth, lines.Prepend($"PROC|{Environment.ProcessId}|{mode}|{Environment.Version}|{Convert.ToHexString(SHA256.HashData(bytes)).ToLower()}"));
}
Thread.Sleep(Timeout.Infinite);
