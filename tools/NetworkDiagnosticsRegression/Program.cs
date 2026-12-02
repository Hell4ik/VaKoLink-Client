using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using VakoLink.AntiDpi.Windows;

const int Own = 96;
const int Teredo = 13;
var before = Snapshot("2001:0:aaaa::1", "fe80::123");
var rotated = Snapshot("2001:0:bbbb::1", "fe80::456");
var proxy = new LocalProxyEndpoint("127.0.0.1", 10808, 0, DateTime.UnixEpoch, 0, []);
var application = Path.Combine(AppContext.BaseDirectory, "Fixture.exe");
var plan = ProxyTunPlan.Build(proxy, null, "Fixture Ethernet", "Fixture Loopback", "172.29.16.1/30", 1234,
    "fixture", selectedApplications: [application], ipv4Only: true);
int failures = 0;

Run("STABLE_START_STOP_RESTART", () =>
{
    var started = WithOwnedAdapter(before);
    Require(Check(before, started).Passed, "startup");
    Require(ProxyCleanupPolicy.Assess(before, started, before, plan).SafeToReleaseJournal, "cleanup");
    Require(Check(before, started).Passed, "restart");
});
Run("ROUTED_ROTATION_WITH_STABLE_FIELDS", () =>
{
    var checks = new[] { Check(before, WithOwnedAdapter(before), 1),
        Check(before, WithOwnedAdapter(rotated), 2), Check(before, WithOwnedAdapter(rotated), 3) };
    Require(checks.All(result => result.Passed), Describe(checks));
    Require(checks[1].TeredoTransitions is [{ ReasonCode: "VERIFIED_TEREDO_ADDRESS_ROTATION" }], "recognition");
});
Run("ROUTED_ROTATION_WITH_SCOPED_LINK_LOCAL_ADDRESS", () =>
{
    var scopedBefore = WithScopedLinkLocalAddress(before);
    var scopedAfter = WithScopedLinkLocalAddress(rotated);
    var checks = new[] { Check(scopedBefore, WithOwnedAdapter(scopedBefore), 1),
        Check(scopedBefore, WithOwnedAdapter(scopedAfter), 2), Check(scopedBefore, WithOwnedAdapter(scopedAfter), 3) };
    Require(checks.All(result => result.Passed), Describe(checks));
    Require(checks[1].TeredoTransitions is [{ ReasonCode: "VERIFIED_TEREDO_ADDRESS_ROTATION" }], "recognition");
});
Run("LINK_LOCAL_SCOPE_MATCH_SAFETY_CONTROLS", () =>
{
    var scopedBefore = WithScopedLinkLocalAddress(before);
    var active = WithOwnedAdapter(WithScopedLinkLocalAddress(rotated));
    var conflictingScope = (JsonObject)active.DeepClone();
    conflictingScope["Routes"]![4]!["DestinationPrefix"] = "fe80::456%22/128";
    Require(!Check(scopedBefore, conflictingScope).Passed, "a different explicit interface scope must fail");

    var duplicate = (JsonObject)active.DeepClone();
    duplicate["Routes"]!.AsArray().Add(Route(Teredo, 23, "fe80::456%13/128", "::", 256));
    Require(!Check(scopedBefore, duplicate).Passed, "two representations of the same /128 must not count as one");

    var otherInterface = (JsonObject)active.DeepClone();
    otherInterface["Routes"]![4]!["InterfaceIndex"] = 22;
    Require(!Check(scopedBefore, otherInterface).Passed, "address and /128 must belong to the same interface");

    var noDefault = (JsonObject)active.DeepClone();
    noDefault["Routes"]!.AsArray().RemoveAt(0);
    Require(!Check(scopedBefore, noDefault).Passed, "default route holds");
});
Run("ROUTED_ROTATION_WITH_EMPTY_DNS_ROW_DRIFT", () =>
{
    // Controlled variant: the historical report does not include the full DNS rows or native projection.
    var changed = WithOwnedAdapter(rotated);
    RemoveInterfaceRows(changed, "DNS", Teredo);
    var checks = new[] { Check(before, WithOwnedAdapter(before), 1), Check(before, changed, 2), Check(before, changed, 3) };
    Require(checks.All(result => result.Passed), Describe(checks));
});
Run("TEREDO_14_0_14_RECOVERS_WITHIN_STARTUP_WINDOW", () =>
{
    var transient = WithOwnedAdapter(before);
    transient["NativeInterfaces"]![0]!["TunnelType"] = 0;
    foreach (var category in new[] { "Addresses", "Routes", "Interfaces" })
        RemoveInterfaceRows(transient, category, Teredo);
    var rejected = Check(before, transient, 1);
    Require(!rejected.Passed && ProxyNetworkIsolation.CanRecheck(rejected), "must reject first frame and recheck");
    Require(!ProxyNetworkIsolation.CanRecheck(Check(before, transient, 3)), "persistent loss must stop");
    Require(Check(before, WithOwnedAdapter(rotated), 2).Passed, "restored default and proven rotation");
});
Run("TEREDO_NATIVE_TYPE_LOST_WHILE_TABLES_STILL_PRESENT", () =>
{
    var transient = WithOwnedAdapter(before);
    transient["NativeInterfaces"]![0]!["TunnelType"] = 0;
    var check = Check(before, transient, 1);
    Require(!check.Passed && ProxyNetworkIsolation.CanRecheck(check), Describe([check]));
    Require(Check(before, WithOwnedAdapter(before), 2).Passed, "restored native type");
});
Run("DORMANT_TEREDO_ACTIVATION_0_14", () =>
{
    var dormant = DormantTeredo(before);
    var active = ActivatedTeredo(rotated);
    active["Adapters"]![0]!["Status"] = "Up";
    var linkOnly = (JsonObject)active.DeepClone();
    linkOnly["Addresses"]!.AsArray().RemoveAt(0);
    linkOnly["Routes"]!.AsArray().RemoveAt(2);
    linkOnly["Routes"]!.AsArray().RemoveAt(0);
    Require(TeredoTransitionPolicy.RequiresSelectedAppIpv6Guard(dormant), "startup must arm IPv6 guard");
    var checks = new[] { Check(dormant, linkOnly, 1, true), Check(dormant, active, 2, true), Check(dormant, active, 3, true) };
    Require(checks.All(c => c.Passed && c.TeredoTransitions is [{ ReasonCode: "VERIFIED_TEREDO_ACTIVATION" }]), Describe(checks));
    var cleanup = ProxyCleanupPolicy.Assess(dormant, active, dormant, plan, selectedAppIpv6ProtectedAtStartup: true);
    Require(cleanup.SafeToReleaseJournal && cleanup.OwnFootprintAbsent && cleanup.StartIsolationVerified
        && cleanup.TeredoRestorationConfirmed == true, "cleaned only owned state");
    Require(Check(dormant, active, 3, true).Passed, "restart");
});
Run("DORMANT_TEREDO_SAFETY_CONTROLS", () =>
{
    var dormant = DormantTeredo(before);
    var active = ActivatedTeredo(rotated);
    var unprotected = Check(dormant, active);
    Require(!unprotected.Passed && unprotected.TeredoRejections is [{ ReasonCode: "TEREDO_ACTIVATION_IPV6_GUARD_REQUIRED" }],
        "unprotected activation must fail");
    var mixed = WithOwnedAdapter(dormant);
    mixed["NativeInterfaces"]![0]!["TunnelType"] = 14;
    var incomplete = Check(dormant, mixed, 1, true);
    Require(incomplete.FailureCode == "TUN_TEREDO_ACTIVATION_UNCONFIRMED"
        && ProxyNetworkIsolation.CanRecheck(incomplete), "incomplete native activation must wait");

    foreach (var (reason, edit) in new (string, Action<JsonObject>)[]
    {
        ("TEREDO_ACTIVATION_NATIVE_ROW_CHANGED", s => s["NativeInterfaces"]![0]!["Guid"] = "00000000-0000-0000-0000-000000000002"),
        ("TEREDO_ACTIVATION_NATIVE_ROW_CHANGED", s => s["NativeInterfaces"]![0]!["Mtu"] = 1500),
        ("TEREDO_ACTIVATION_DNS_CHANGED", s => s["DNS"]![0]!["ServerAddresses"] = new JsonArray("2001:db8::53")),
        ("TEREDO_ACTIVATION_DEFAULT_ADDED", s => s["Routes"]!.AsArray().Add(Route(Teredo, 23, "::/0", "::", 256))),
        ("TEREDO_ACTIVATION_ROUTES_UNCONFIRMED", s => s["Routes"]![2]!["DestinationPrefix"] = "2001:0:bbbb::2/128"),
        ("TEREDO_ACTIVATION_ROUTES_UNCONFIRMED", s => s["Routes"]!.AsArray().Add(Route(Teredo, 23, "fe80::/64", "::", 256))),
        ("TEREDO_ACTIVATION_ROWS_UNCONFIRMED", s => s["Routes"]!.AsArray().Add(Route(Teredo, 23, "2001:db8::/32", "::", 256))),
        ("TEREDO_ACTIVATION_ADAPTER_CHANGED", s => s["Adapters"]![0]!["Name"] = "Different interface")
    })
    {
        var changed = (JsonObject)active.DeepClone();
        edit(changed);
        var check = Check(dormant, changed, 3, true);
        Require(!check.Passed && check.TeredoRejections?.Any(r => r.ReasonCode == reason) == true, reason);
    }

    var changedMain = (JsonObject)active.DeepClone();
    changedMain["Routes"]!.AsArray().Single(row => (int?)row!["InterfaceIndex"] == 5)!["NextHop"] = "192.0.2.2";
    Require(Check(dormant, changedMain, 3, true).FailureCode == "TUN_NON_TUN_ROUTE_CHANGED", "physical gateway");
    var ordinary = (JsonObject)dormant.DeepClone();
    ordinary["NativeInterfaces"]![0]!["Type"] = 6;
    Require(!TeredoTransitionPolicy.RequiresSelectedAppIpv6Guard(ordinary), "ordinary adapter not eligible");
    Require(!Check(ordinary, active, 3, true).Passed, "ordinary adapter not ignored");
});
Run("PHYSICAL_IP_GATEWAY_DNS_AND_INTERFACE_CHANGES", () =>
{
    foreach (var (category, field, value, reason) in new (string, string, JsonNode, string)[]
    {
        ("Addresses", "IPAddress", JsonValue.Create("192.0.2.3")!, "TUN_NON_TUN_ADDRESS_CHANGED"),
        ("Routes", "NextHop", JsonValue.Create("192.0.2.2")!, "TUN_NON_TUN_ROUTE_CHANGED"),
        ("DNS", "ServerAddresses", new JsonArray("192.0.2.54"), "TUN_NON_TUN_DNS_CHANGED"),
        ("Adapters", "Name", JsonValue.Create("Fixture Ethernet")!, "TUN_NON_TUN_ADAPTER_CHANGED")
    })
    {
        var newNetwork = (JsonObject)before.DeepClone();
        var physical = newNetwork[category]!.AsArray().Single(row => (int?)row!["InterfaceIndex"] == 5)!;
        physical[field] = value;
        var during = WithOwnedAdapter(newNetwork);
        Require(Check(before, during, 3).FailureCode == reason, reason);
        var cleanup = ProxyCleanupPolicy.Assess(before, during, newNetwork, plan);
        Require(cleanup.SafeToReleaseJournal && !cleanup.GlobalBaselineEqual, "owned cleanup while external state differs");
        Require(Check(newNetwork, during).Passed, "restart with fresh baseline");
    }
});
Run("CLEANUP_JOURNAL_WITH_AND_WITHOUT_OWN_RESIDUE", () =>
{
    var during = WithOwnedAdapter(before);
    var clean = ProxyCleanupPolicy.Assess(before, during, before, plan);
    var blocked = ProxyCleanupPolicy.Assess(before, during, during, plan);
    Require(clean.SafeToReleaseJournal, "verified clean");
    Require(!blocked.SafeToReleaseJournal && blocked.Blockers.Contains("TUN_OWN_ADAPTER_REMAINS")
        && blocked.Blockers.Contains("TUN_OWN_ADDRESS_REMAINS"), "owned residue blocks recovery");
    Require(ProxyNetworkIsolation.FinalFailure("TUN_NON_TUN_ADDRESS_CHANGED", true) == "TUN_NON_TUN_ADDRESS_CHANGED",
        "primary retained after cleanup");
    Require(ProxyNetworkIsolation.FinalFailure("TUN_OWN_ADAPTER_REMAINS", true) is null, "resolved cleanup error clears");
});
Run("OTHER_VIRTUAL_ADDRESS_AND_TEREDO_DEFAULT_REJECTED", () =>
{
    var other = WithOwnedAdapter(rotated);
    other["Addresses"]!.AsArray().Add(Address(22, 23, "2001:db8::40", 64, 2));
    Require(Check(before, other).FailureCode == "TUN_NON_TUN_ADDRESS_CHANGED", "foreign adapter changes");
    var noDefault = WithOwnedAdapter(rotated);
    noDefault["Routes"]!.AsArray().RemoveAt(0);
    Require(!Check(before, noDefault).Passed, "Teredo default missing");
    var wrongMetric = WithOwnedAdapter(rotated);
    wrongMetric["Routes"]![0]!["RouteMetric"] = 255;
    Require(!Check(before, wrongMetric).Passed, "Teredo default metric changed");
    var dns = WithOwnedAdapter(rotated);
    dns["DNS"]![0]!["ServerAddresses"] = new JsonArray("2001:db8::53");
    Require(Check(before, dns).FailureCode == "TUN_NON_TUN_DNS_CHANGED", "nonempty DNS must fail");
});
Run("SOCKS_LOOP_AND_IPV4_ONLY_PLAN", () =>
{
    var loop = WithOwnedAdapter(before);
    loop["Routes"]!.AsArray().Add(Route(Own, 2, "127.0.0.0/8", "0.0.0.0", 1));
    var check = Check(before, loop, 1);
    Require(check.FailureCode == "TUN_LOCAL_PROXY_ROUTE_NOT_EXCLUDED" && !ProxyNetworkIsolation.CanRecheck(check), "loop");
    Require((bool?)plan["inbounds"]![0]!["auto_route"] == true
        && plan["inbounds"]![0]!["address"]!.AsArray().Count == 1, "IPv4 only with AutoRoute");
    Require((string?)plan["outbounds"]![0]!["type"] == "socks"
        && (string?)plan["route"]!["final"] == "direct", "SOCKS and control route");
});
Run("FRESH_BASELINE_AFTER_PHYSICAL_CHANGE", () =>
{
    var changed = (JsonObject)before.DeepClone();
    changed["DNS"]![1]!["ServerAddresses"] = new JsonArray("192.0.2.54");
    var snapshots = new Queue<JsonObject>([before, changed, changed]);
    var checks = new List<BaselineStabilityCheck>();
    var captured = ProxyBaselineStability.CaptureAsync(() => Task.FromResult(snapshots.Dequeue()), checks.Add)
        .GetAwaiter().GetResult();
    Require(checks is [{ Stable: false }, { Stable: true }] && ReferenceEquals(captured, changed), "must use stable new baseline");
    Require(Check(captured, WithOwnedAdapter(changed)).Passed, "startup after DHCP");
});
Run("SOCKS_NO_LISTENER", () =>
{
    using var reservation = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    reservation.Bind(new IPEndPoint(IPAddress.Loopback, 0));
    var closedEndpoint = proxy with { Port = ((IPEndPoint)reservation.LocalEndPoint!).Port };
    var result = ProxyHealthCheck.RunAsync(closedEndpoint, 1500).GetAwaiter().GetResult();
    // Windows may refuse the connection or leave the bound-but-not-listening socket until the deadline.
    Require(!result.Ready && !result.Socks5 && result.Attempts is { Count: > 0 }
        && result.Attempts.All(attempt => attempt.Stage == "LocalSocketConnect"), result.Failure ?? "unexpected success");
});
Run("STOP_BARRIER_CANCEL_ERROR_AND_TIMEOUT", () =>
{
    var pending = new TaskCompletionSource();
    Require(ProxyStopBarrier.DrainAsync(null, 100).GetAwaiter().GetResult() == "NotStarted", "preflight");
    Require(ProxyStopBarrier.DrainAsync(Task.FromCanceled(new CancellationToken(true)), 100).GetAwaiter().GetResult()
        == "FinishedWithError_CoreStopMustContinue", "cancelled diagnostic");
    Require(ProxyStopBarrier.DrainAsync(Task.FromException(new IOException("fixture")), 100).GetAwaiter().GetResult()
        == "FinishedWithError_CoreStopMustContinue", "failed diagnostic");
    Require(ProxyStopBarrier.DrainAsync(pending.Task, 100).GetAwaiter().GetResult()
        == "Timeout_CoreStopMustContinue", "pending task must not prevent core stop");
});
Console.WriteLine($"Failed: {failures}");
return failures == 0 ? 0 : 1;

void Run(string name, Action test)
{
    try { test(); Console.WriteLine($"PASS {name}"); }
    catch (Exception error) { failures++; Console.WriteLine($"FAIL {name}: {error.Message}"); }
}
static void Require(bool condition, string detail)
{
    if (!condition) throw new InvalidOperationException(detail);
}
static string Describe(IEnumerable<NetworkIsolationCheck> checks) => string.Join(", ",
    checks.Select(c => $"{c.Snapshot}:{c.FailureCode ?? "PASS"}"));
static NetworkIsolationCheck Check(JsonObject baseline, JsonObject active, int number = 3, bool ipv6Protected = false) =>
    ProxyNetworkIsolation.Evaluate(baseline, active, Own, "127.0.0.1", number, 500 * number, ipv6Protected);
static JsonObject DormantTeredo(JsonObject original)
{
    var dormant = (JsonObject)original.DeepClone();
    dormant["NativeInterfaces"]![0]!["TunnelType"] = 0;
    dormant["NativeInterfaces"]![0]!["OperStatus"] = 2;
    dormant["Adapters"]![0]!["Status"] = "Disconnected";
    foreach (var category in new[] { "Addresses", "Routes", "Interfaces" })
        RemoveInterfaceRows(dormant, category, Teredo);
    return dormant;
}
static JsonObject ActivatedTeredo(JsonObject original)
{
    var active = WithOwnedAdapter(original);
    active["Routes"]!.AsArray().RemoveAt(0);
    return active;
}
static JsonObject WithScopedLinkLocalAddress(JsonObject original)
{
    var snapshot = (JsonObject)original.DeepClone();
    var row = snapshot["Addresses"]!.AsArray().Single(row =>
        (int?)row!["InterfaceIndex"] == Teredo && (int?)row["PrefixOrigin"] == 2)!;
    row["IPAddress"] = (string)row["IPAddress"]! + "%" + Teredo;
    return snapshot;
}
static void RemoveInterfaceRows(JsonObject snapshot, string category, int index)
{
    var array = snapshot[category]!.AsArray();
    foreach (var item in array.Where(row => (int?)row!["InterfaceIndex"] == index).ToArray())
        array.Remove(item);
}
static JsonObject WithOwnedAdapter(JsonObject original)
{
    var active = (JsonObject)original.DeepClone();
    active["Adapters"]!.AsArray().Add(new JsonObject
        { ["InterfaceIndex"] = Own, ["Name"] = ProxyTunPlan.AdapterName, ["HardwareInterface"] = false });
    active["Addresses"]!.AsArray().Add(Address(Own, 2, "172.29.16.1", 30, 1));
    active["Routes"]!.AsArray().Add(Route(Own, 2, "172.29.16.0/30", "0.0.0.0", 1));
    return active;
}
static JsonObject Snapshot(string teredo, string local)
{
    var snapshot = JsonNode.Parse("""
        {
          "Physical":{"Index":5,"Hardware":true},"Proxy":{"Enable":1},"Firewall":[],
          "Adapters":[{"InterfaceIndex":13,"HardwareInterface":false,"Name":"Synthetic","Status":"Up"},
                      {"InterfaceIndex":5,"HardwareInterface":true,"Name":"Fixture Wi-Fi","Status":"Up"}],
          "NativeInterfaces":[{"InterfaceIndex":13,"Guid":"00000000-0000-0000-0000-000000000001","Type":131,
                               "TunnelType":14,"Hardware":false,"AdminStatus":1,"OperStatus":1,"Mtu":1280}],
          "Interfaces":[{"InterfaceIndex":13,"AddressFamily":23,"InterfaceMetric":1,"NlMtu":1280,"Dhcp":1,"ConnectionState":1}],
          "DNS":[{"InterfaceIndex":13,"AddressFamily":23,"ServerAddresses":[]},
                 {"InterfaceIndex":5,"AddressFamily":2,"ServerAddresses":["192.0.2.53"]}],
          "Addresses":[],"Routes":[]
        }
        """)!.AsObject();
    snapshot["Addresses"] = new JsonArray(Address(Teredo, 23, teredo, 64, 4), Address(Teredo, 23, local, 64, 2),
        Address(5, 2, "192.0.2.4", 24, 3));
    snapshot["Routes"] = new JsonArray(Route(Teredo, 23, "::/0", "::", 256), Route(Teredo, 23, "2001:0::/32", "::", 256),
        Route(Teredo, 23, "fe80::/64", "::", 256), Route(Teredo, 23, teredo + "/128", "::", 256),
        Route(Teredo, 23, local + "/128", "::", 256), Route(Teredo, 23, "ff00::/8", "::", 256),
        Route(5, 2, "0.0.0.0/0", "192.0.2.1", 1));
    return snapshot;
}
static JsonObject Address(int index, int family, string ip, int length, int origin) =>
    new() { ["InterfaceIndex"] = index, ["AddressFamily"] = family, ["IPAddress"] = ip,
        ["PrefixLength"] = length, ["PrefixOrigin"] = origin };
static JsonObject Route(int index, int family, string prefix, string gateway, int metric) =>
    new() { ["InterfaceIndex"] = index, ["AddressFamily"] = family, ["DestinationPrefix"] = prefix,
        ["NextHop"] = gateway, ["RouteMetric"] = metric };
