# Loads a harmless assembly from bytes, removes the file, then waits for a RAM capture.
$src = @'
public class DemoImplant {
    public static string Beacon = "https://c2.example.invalid/checkin";
    public static string Run() { return "ran:" + Beacon; }
}
'@
$dll = Join-Path ([IO.Path]::GetTempPath()) 'DemoImplant.dll'
Add-Type -TypeDefinition $src -OutputAssembly $dll -OutputType Library
$bytes = [IO.File]::ReadAllBytes($dll)
$hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-', '').ToLower()
[IO.File]::Delete($dll)
$asm = [Reflection.Assembly]::Load($bytes)
$bytes = $null
$asm.GetType('DemoImplant')::Run()
"Runtime    $([Environment]::Version)"
"Assemblies $([AppDomain]::CurrentDomain.GetAssemblies().Count)"
"SHA256     $hash"
"READY      PID $PID"
Start-Sleep -Seconds 36000
