using System.Net;
using QeliCli;
using Qeli.Shared.Model;
using Qeli.Shared.Vpn;
using QeliWin.Service;

internal static class Tests
{
    private static int checks;
    private static void Check(bool ok,string name) {checks++;if(!ok)throw new Exception(name);}
    private static void Reject(params string[] args) {
        try {CommandLine.Parse(args);throw new Exception("Accepted invalid arguments: "+string.Join(' ',args));}
        catch(CliFailure e) {Check(e.ExitCode==2,"usage classification");}
    }
    private static void RunSocketRecoveryTests()
    {
        const string message = "Получен недопустимый аргумент";
        NativeTransportCore.NativeEvent Error(uint format, string payload) =>
            new(NativeTransportCore.EventError, NativeTransportCore.StateFailed, format, 1, 0, -10, payload);
        var legacy = NativeTransportCore.DecodeFailure(Error(NativeTransportCore.PayloadUtf8, message));
        Check(legacy.Message == message && legacy.Socket is null, "legacy native DLL errors retain their text");
        var malformed = NativeTransportCore.DecodeFailure(Error(NativeTransportCore.PayloadJson, "{"));
        Check(malformed.Socket is null, "malformed diagnostics cannot trigger route recovery");
        foreach (int code in new[] { 10022, 10051, 10065 })
        {
            string payload = System.Text.Json.JsonSerializer.Serialize(new
            {
                message,
                socket = new { os_error = code, phase = "udp-server-hello", operation = "recv",
                    local = "[2001:db8::3]:51000", remote = "[2001:db8::4]:8449" }
            });
            var error = NativeTransportCore.DecodeFailure(Error(NativeTransportCore.PayloadJson, payload));
            Check(error.Message == message && error.Socket is
                { Phase: "udp-server-hello", Operation: "recv", Local.Port: 51000, Remote.Port: 8449 }
                && error.Socket.OsError == code, $"native UDP stage, operation and endpoints survive ABI for {code}");
            Check(error.Socket?.RouteUnavailable == (code != 10022), $"only route errors wake retry ({code})");
        }
        var noEndpoint = NativeTransportCore.DecodeFailure(Error(NativeTransportCore.PayloadJson,
            """{"message":"unreachable","socket":{"os_error":10065,"phase":"udp-carrier","operation":"connect","remote":null,"local":null}}"""));
        Check(noEndpoint.Socket is { RouteUnavailable: false }, "no early wake without an exact destination");

        const int scheduled = 54_000;
        var external = IPAddress.Parse("203.0.113.9");
        var apipa = IPAddress.Parse("169.254.232.35");
        var lan = IPAddress.Parse("192.168.1.229");
        var gateway = IPAddress.Parse("192.168.1.1");
        Check(!QeliWin.Vpn.NetworkConfigurator.UsableCarrierSource(apipa, external, gateway),
            "APIPA with a stale gateway cannot recover reachability to an external server");
        Check(!QeliWin.Vpn.NetworkConfigurator.UsableCarrierSource(apipa, external, null),
            "APIPA cannot reach an external server advertised as on-link either");
        var linkLocalPeer = IPAddress.Parse("169.254.42.1");
        Check(QeliWin.Vpn.NetworkConfigurator.UsableCarrierSource(apipa, linkLocalPeer, null)
            && !QeliWin.Vpn.NetworkConfigurator.UsableCarrierSource(apipa, linkLocalPeer, gateway),
            "a deliberately link-local server remains usable only on-link");
        Check(QeliWin.Vpn.NetworkConfigurator.UsableCarrierSource(lan, external, gateway),
            "a private address with a route through the LAN gateway is usable");
        Check(QeliWin.Vpn.NetworkConfigurator.UsableCarrierSource(IPAddress.Parse("2001:db8::1"),
            IPAddress.Parse("2001:db8::2"), IPAddress.Parse("fe80::1")),
            "a usable IPv6 source may use a link-local IPv6 gateway");
        (long Elapsed, int Early, bool Cancelled) Simulate(string? initial, Func<long, string?> route, long cancelAt = long.MaxValue)
        {
            long now = 0;
            int early = 0;
            bool cancelled = VpnTunnelBase.WaitForCarrierRoute(scheduled, initial, () => route(now),
                () => now, ms => { now += ms; return now >= cancelAt; }, _ => early++);
            return (now, early, cancelled);
        }
        Check(Simulate(null, t => t < 8000 ? null : "Ethernet") == (8000, 1, false),
            "returned route wakes a long backoff immediately");
        Check(Simulate(null, _ => "Wi-Fi") == (1500, 1, false), "early wake keeps the dial rate floor");
        Check(Simulate("Wi-Fi", t => t < 3500 ? "Wi-Fi" : "Ethernet") == (3500, 1, false),
            "a different usable route wakes the existing attempt");
        Check(Simulate("Wi-Fi", t => t < 500 || t >= 2500 ? "Wi-Fi" : null) == (2500, 1, false),
            "same route can wake retry after a real observed outage");
        Check(Simulate("Wi-Fi", _ => "Wi-Fi") == (scheduled, 0, false),
            "unreachable host with unchanged route retains exponential backoff");
        Check(Simulate(null, _ => null) == (scheduled, 0, false),
            "missing route does not extend the existing bounded delay");
        Check(Simulate(null, _ => null, 2000) == (2000, 0, true), "manual disconnect cancels route wait");

        (long Elapsed, int Parked, int Restored, bool Cancelled) ParkUntil(
            long ipAt, long routeAt, long cancelAt = long.MaxValue)
        {
            long now = 0;
            int parked = 0, restored = 0;
            string? Observe() => QeliWin.Vpn.NetworkConfigurator.UsableCarrierSource(
                now < ipAt ? apipa : lan, external, gateway) && now >= routeAt ? "Wi-Fi" : null;
            var cancelled = VpnTunnelBase.WaitForCarrierRoute(scheduled, null, Observe, () => now,
                ms => { now += ms; return now >= cancelAt; }, _ => restored++, () => parked++);
            return (now, parked, restored, cancelled);
        }
        Check(ParkUntil(8000, 5000) == (8000, 0, 1, false),
            "a stale route does not wake the retry until the ordinary IPv4 is back");
        Check(ParkUntil(59_000, 61_500) == (61_500, 1, 1, false),
            "an offline retry parks past backoff and waits for both usable IP and route");
        Check(ParkUntil(long.MaxValue, 0, 55_000) == (55_000, 1, 0, true),
            "manual disconnect cancels an offline retry without a false restoration log");
    }

    private static void RunConfigChecks()
    {
        var ini = Path.Combine(Path.GetTempPath(), $"qeli-validate-{Guid.NewGuid():N}.ini");
        try
        {
            File.WriteAllText(ini, "[qeli]\nserver = example.com:443\nuser = demo\npass = demo\nbind_static = false\n");
            Check(Program.ReadConfig(ini).ServerAddress == "example.com", "valid CLI file");
            foreach (string invalid in new[] {
                "", "   ", "not-an-ini", new string('x', 256 * 1024 + 1),
                "[qeli]\nserver = example.com:443\nuser = demo\npass = demo\nbind_static = false\n" +
                "windows_persistent_adapter = true\napps_mode = include\napps = C:\\Tools\\app.exe\n"
            }) {
                File.WriteAllText(ini, invalid);
                try {
                    Program.ReadConfig(ini);
                    throw new Exception("Invalid CLI profile accepted");
                } catch (CliFailure failure) {
                    Check(failure.ExitCode == 3, "invalid config before service transition");
                }
            }
        }
        finally { File.Delete(ini); }
    }

    public static int Main(string[] optionsForTests)
    {
        try {
            if (optionsForTests is ["--config-only"])
            {
                RunConfigChecks();
                Console.WriteLine($"{checks} CLI configuration checks passed");
                return 0;
            }
            PersistentWintunCallbackTests.Run(Check);
            QeliWin.Vpn.AdapterSharingSelfTest.Run((name, ok) => Check(ok, name));
            QeliWin.Vpn.TunnelIpv6PolicySelfTest.Run((name, ok) => Check(ok, name));
            RunSocketRecoveryTests();
            Check(CommandLine.Parse([]).Command=="help","empty invocation");
            Check(CommandLine.Parse(["--version","--json"]).Json,"global version/json");
            Check(CommandLine.Parse(["run","--config","C:\\РєРёСЂРёР»Р»РёС†Р° Рё РїСЂРѕР±РµР»С‹\\profile.ini"]).Config!.Contains("РєРёСЂРёР»Р»РёС†Р°"),"Unicode literal config path");
            Check(CommandLine.Parse(["run","--config","-"]).Duration==null,"no implicit 30-second stop");
            Check(CommandLine.Parse(["run","--config","x","--duration","300"]).Duration==300,"explicit duration");
            Check(CommandLine.Parse(["connect","--config","x"]).Timeout==60,"connection deadline");
            Check(CommandLine.Parse(["logs","--follow","--json-lines"]).Follow,"stream mode");
            foreach(var args in new string[][] {
                ["run"],["run","--config"],["run","--config","x","--timeout","0"],
                ["run","--config","x","--duration","-1"],["run","--config","x","--duration","99999999999"],
                ["status","--config","x"],["status","--duration","5"],["wait"],["wait","--state","error"],
                ["logs","--follow","--json"],["status","--json-lines"],["status","--follow"],
                ["status","--json","--json"],["run","--config","x","--config","y"],
                ["connect","--config","x","--pass=canary"],["connect","x"],["config","validate","--config","x","unexpected"]
            }) Reject(args);
            Check(Program.Classify(new UnauthorizedAccessException()).ExitCode==4,"access code");
            Check(Program.Classify(new TimeoutException()).ExitCode==6,"deadline code");
            Check(Program.Classify(new OperationCanceledException()).ExitCode==12,"cancel code");
            Check(Program.Classify(new TunnelBusyException("localized")).ExitCode==5,"typed busy exception");
            Check(Program.TransportFailure("localized status",TunnelFailureKind.Busy).ExitCode==5,"typed service busy");
            Check(Program.TransportFailure("Another Qeli GUI, CLI or service owns the VPN").ExitCode==5,"legacy service busy");
            using(var cancelled=new CancellationTokenSource()) {
                cancelled.Cancel();
                var tunnel=new QeliWin.Vpn.VpnTunnel();
                bool stopped=false;
                try {tunnel.TestHandshake(new VpnConfig(),cancelled.Token);}
                catch(OperationCanceledException) {stopped=true;}
                Check(stopped,"cancelled handshake must not start a transport");
            }
            Check(Program.Classify(new InvalidOperationException("secret")).Message.Contains("secret")==false,"exception does not leak secret");
            Check(Program.TransportFailure("SERVER KEY MISMATCH").ExitCode==8,"identity mismatch");
            Check(Program.TransportFailure("authentication failed").ExitCode==7,"auth classification");
            Check(Program.TransportFailure("localized status",TunnelFailureKind.ServerKeyMismatch).ExitCode==8,"typed identity error survives localized status");
            Check(Program.TransportFailure("generic retry status",TunnelFailureKind.Authentication).ExitCode==7,"typed auth survives generic retry status");
            Check(TunnelFailurePolicy.FromNativeError("auth failed: rejected")==TunnelFailureKind.Authentication,"native auth category");
            Check(TunnelFailurePolicy.FromNativeError("SERVER KEY MISMATCH - possible MITM")==TunnelFailureKind.ServerKeyMismatch,"native key category");
            Check(TunnelFailurePolicy.FromNativeError("socket closed")==TunnelFailureKind.Transport,"unknown native error remains transport");
            var routeCalls=new List<string>();
            var existingRoute=new QeliWin.Vpn.PersistentWintunNetwork.Route("::/1","::",1);
            var borrowedState=new QeliWin.Vpn.PersistentWintunNetwork.State {
                Before=new() {Routes=[existingRoute]}, Routes=[existingRoute]
            };
            using(var network=new QeliWin.Vpn.NetworkConfigurator(_=>{},(file,args,optional)=>{routeCalls.Add(args);return true;})) {
                network.PersistentState=borrowedState;
                network.PersistentInterfaceIndex=123;
                network.SetFullTunnelRoutesV6("owned");
            }
            Check(!routeCalls.Any(x=>x.Contains(" route ::/1 ")),"pre-existing IPv6 route never added or deleted");
            Check(routeCalls.Count(x=>x.Contains(" add route "))==4,"other full-tunnel routes installed");
            Check(routeCalls.Count(x=>x.Contains(" delete route "))==4,"only created routes undone");
            Check(QeliWin.Vpn.PersistentWintunNetwork.WasRoutePresent(borrowedState,new("0:0:0:0:0:0:0:0/1","0:0:0:0:0:0:0:0",1)),"canonical route identity");
            foreach(var conflict in new[] {new QeliWin.Vpn.PersistentWintunNetwork.Route("::/1","::",2),new("::/1","fe80::1",1)}) {
                bool rejected=false;
                try {QeliWin.Vpn.PersistentWintunNetwork.WasRoutePresent(borrowedState,conflict);}
                catch(InvalidOperationException) {rejected=true;}
                Check(rejected,"existing IPv6 metric/next-hop conflict refused");
            }
            var snapshot=new ServiceStatus {Status="Connected",ControlProtocolVersion=1,ProfileId="new",SessionId="session",Time=DateTime.Now,MonotonicTimeMs=100};
            var observation=new ServiceObservation(VpnStatus.Connected,null,snapshot);
            Check(ServiceResultPolicy.Connected(observation,"new",100),"correlated connected status");
            Check(!ServiceResultPolicy.Connected(observation,"old",100),"other profile cannot confirm connect");
            Check(!ServiceResultPolicy.Connected(observation,"new",101),"old snapshot cannot confirm connect");
            Check(!ServiceResultPolicy.Connected(new(VpnStatus.Error,null,snapshot),"new",100),"error cannot confirm connect");
            bool ConfirmsStop(ServiceStatus? terminal, System.ServiceProcess.ServiceControllerStatus initial,
                long requestedAt = 100, long now = 101)
            {
                try { ServiceManager.RequireCleanShutdown(terminal, initial, requestedAt, now); return true; }
                catch (InvalidOperationException) { return false; }
            }
            const System.ServiceProcess.ServiceControllerStatus runningState = System.ServiceProcess.ServiceControllerStatus.Running;
            const System.ServiceProcess.ServiceControllerStatus stoppedState = System.ServiceProcess.ServiceControllerStatus.Stopped;
            Check(!ConfirmsStop(null, runningState),"missing cleanup confirmation");
            Check(ConfirmsStop(null, stoppedState),"never-run installed service stops idempotently");
            Check(!ConfirmsStop(snapshot, runningState),"connected cannot confirm cleanup");
            snapshot.Status="Disconnected";
            Check(ConfirmsStop(snapshot, runningState),"fresh cleanup confirmation from legacy worker");
            snapshot.CleanShutdown = false;
            Check(!ConfirmsStop(snapshot, runningState) && !ConfirmsStop(snapshot, stoppedState),
                "current idle heartbeat cannot confirm terminal cleanup");
            snapshot.CleanShutdown = true;
            Check(ConfirmsStop(snapshot, runningState) && ConfirmsStop(snapshot, stoppedState),"fresh explicit stop confirmation");
            Check(!ConfirmsStop(snapshot, runningState, requestedAt: 101),"stale cleanup confirmation");
            snapshot.Status="Error";
            snapshot.CleanShutdown = false;
            Check(!ConfirmsStop(snapshot, runningState) && !ConfirmsStop(snapshot, stoppedState),"cleanup failure survives SCM stop");
            snapshot.Status="Disconnected";
            snapshot.MonotonicTimeMs=null;
            snapshot.CleanShutdown=null;
            Check(!ConfirmsStop(snapshot, runningState),"legacy status without timestamp cannot confirm a new stop");
            var ini=Path.Combine(Path.GetTempPath(),"qeli-cli-parser-"+Guid.NewGuid().ToString("N")+".ini");
            try {
                File.WriteAllText(ini,"[qeli]\nserver = 192.0.2.1:443\nproto = tcp\nuser = fixture\npass = canary-password\nmode = fake-tls\n");
                var parsed=Program.ReadConfig(ini);
                Check(parsed.ServerAddress=="192.0.2.1","actual native INI parser");
                Check(parsed.Id==Program.ReadConfig(ini).Id,"stable file profile identity across invocations");
                RunConfigChecks();
                using var listener=new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback,0);
                listener.Start();
                int port=((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
                File.WriteAllText(ini,$"[qeli]\nserver = 127.0.0.1:{port}\nproto = tcp\nuser = fixture\npass = canary-password\nmode = fake-tls\ntimeout = 3\n");
                using(var cancelled=new CancellationTokenSource()) {
                    cancelled.Cancel();bool stopped=false;
                    try {Program.Execute(CommandLine.Parse(["probe","--config",ini]),cancelled.Token);}
                    catch(OperationCanceledException) {stopped=true;}
                    Check(stopped && !listener.Pending(),"CLI pre-cancelled probe does not dial");
                }
                using(var cancellation=new CancellationTokenSource()) {
                    var probing=Task.Run(()=>Program.Execute(CommandLine.Parse(["probe","--config",ini]),cancellation.Token));
                    using var peer=listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();
                    cancellation.Cancel();bool stopped=false;
                    try {probing.WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();}
                    catch(OperationCanceledException) {stopped=true;}
                    Check(stopped,"CLI in-flight probe cancellation stops and frees native owner");
                }
            } finally {File.Delete(ini);}
            using(var entered=new ManualResetEventSlim())
            using(var release=new ManualResetEventSlim()) {
                var sink=new BoundedLogSink(_=>{entered.Set();release.Wait();});
                try {
                    sink.Write("first");Check(entered.Wait(2000),"log pump started");
                    for(int i=0;i<1000;i++)sink.Write("bounded");
                    Check(sink.Dropped>0,"slow log reader has bounded backlog");
                    var elapsed=System.Diagnostics.Stopwatch.StartNew();sink.Dispose();
                    Check(elapsed.Elapsed<TimeSpan.FromSeconds(2),"slow log reader cannot indefinitely block disposal");
                } finally {release.Set();}
            }
            var package=Path.Combine(Path.GetTempPath(),"qeli-cli-trust-"+Guid.NewGuid().ToString("N"));
            try {
                Directory.CreateDirectory(Path.Combine(package,"runtimes"));
                var sidecar=Path.Combine(package,"runtimes","dependency.dll");File.WriteAllText(sidecar,"fixture");
                bool refused=false;
                try {ServiceManager.ValidatePackageTree(package,p=>{if(p==sidecar)throw new UnauthorizedAccessException();});}
                catch(UnauthorizedAccessException) {refused=true;}
                Check(refused,"untrusted nested dependency refuses LocalSystem package");
            } finally {Directory.Delete(package,true);}
            Lifecycle();
            Console.WriteLine($"PASS: {checks} CLI lifecycle, parser and service-result checks");return 0;
        } catch(Exception e) {Console.Error.WriteLine(e);return 1;}
    }
    private static void Lifecycle()
    {
        var config=new VpnConfig {ServerAddress="192.0.2.1",Port=443,Username="fixture",Password="canary"};
        var options=CommandLine.Parse(["run","--config","fixture","--timeout","1"]);
        foreach(var reason in new[]{"SERVER KEY MISMATCH","authentication failed","transport failed"}) {
            var fake=new Fake {Fail=reason};
            try {Foreground.Run(config,options,CancellationToken.None,fake);throw new Exception("Expected failure");}
            catch(CliFailure e) {Check(e.ExitCode==Program.TransportFailure(reason).ExitCode,"terminal failure exit");}
            Check(fake.Stops==1,"terminal failure always cleans up");
        }
        var cleanup=new Fake {Fail="transport failed",CleanupFails=true};
        try {Foreground.Run(config,options,CancellationToken.None,cleanup);throw new Exception("Expected cleanup failure");}
        catch(CliFailure e) {Check(e.ExitCode==10,"cleanup failure overrides initial error");}
        var rejected=new Fake {Refuse=true};
        try {Foreground.Run(config,options,CancellationToken.None,rejected);throw new Exception("Expected refusal");}
        catch(CliFailure e) {Check(e.ExitCode==5 && rejected.Stops==1,"refused start and cleanup");}
        var pending=new Fake();
        try {Foreground.Run(config,options,CancellationToken.None,pending);throw new Exception("Expected startup deadline");}
        catch(CliFailure e) {Check(e.ExitCode==6 && pending.Stops==1,"startup deadline always cleans up");}
        using var cancelled=new CancellationTokenSource();cancelled.Cancel();
        var notStarted=new Fake();
        try {Foreground.Run(config,options,cancelled.Token,notStarted);throw new Exception("Expected cancellation");}
        catch(OperationCanceledException) {Check(notStarted.Starts==0,"pre-cancel does not start VPN");}
        using var stop=new CancellationTokenSource();var connected=new Fake {Connect=true};
        _=Task.Run(async()=>{await Task.Delay(100);stop.Cancel();});
        _=Foreground.Run(config,options,stop.Token,connected);
        Check(connected.Starts==1 && connected.Stops==1,"connected cancellation performs one cleanup");
    }
    private sealed class Fake:IConsoleTunnel
    {
        public event Action<string>? LogLine;
        public event Action<VpnStatus,string?>? StatusChanged;
        public event Action? RunCompleted;
        public TunnelFailureKind FailureKind {get;set;}
        public string LogLevel {private get;set;}="info";
        public long BytesUp=>10;public long BytesDown=>20;
        internal int Starts,Stops;internal bool Refuse,CleanupFails,Connect;internal string? Fail;
        public bool Start(VpnConfig config) {
            Starts++;LogLine?.Invoke("fixture canary");
            if(Fail!=null)StatusChanged?.Invoke(VpnStatus.Error,Fail);
            else if(Connect)StatusChanged?.Invoke(VpnStatus.Connected,null);
            return !Refuse;
        }
        public void Stop(){Stops++;if(CleanupFails)throw new IOException("fixture");RunCompleted?.Invoke();}
        public void OnNetworkChanged() { }
    }
}
