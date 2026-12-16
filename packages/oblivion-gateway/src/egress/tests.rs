use super::*;
use crate::tools::ToolsProxy;
use oblivion_transport::{Authentication, Metadata};
use oblivion_transport::policy::Access;
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::oneshot;

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HOST: &[u8] = b"api.abliteration.ai";

fn configuration(endpoint: SocketAddrV4, authenticated: bool) -> Credentials {
    Credentials {
        session_token: Zeroizing::new(TOKEN.into()),
        tools: None,
        transport: Transport::Socks5 {
            endpoint,
            authentication: authenticated.then(|| Authentication {
                username: Zeroizing::new("external-user".into()),
                password: Zeroizing::new("external-password".into()),
            }),
        },
    }
}

async fn fixture(
    authenticated: bool,
) -> (
    Arc<Egress>,
    TcpStream,
    TcpListener,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    configured_fixture(authenticated, Some(tools(json!([
        {"destination": "api.abliteration.ai", "port": 443, "action": "allow"}
    ])))).await
}

async fn configured_fixture(
    authenticated: bool,
    tools: Option<Tools>,
) -> (
    Arc<Egress>,
    TcpStream,
    TcpListener,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // The unit fixture supplies a prevalidated internal configuration so its
    // real proxy can use a dynamic loopback port. Egress::new rejects this
    // endpoint in production; validation has independent coverage below.
    let egress = Arc::new(Egress {
        credentials: Credentials {
            tools,
            ..configuration(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, upstream.local_addr().unwrap().port()),
                authenticated,
            )
        },
        cancelled: CancellationToken::new(),
        refused: Mutex::default(),
        proxy_failed: AtomicBool::new(false),
    });
    let server = tokio::spawn(egress.clone().serve(listener));
    let client = TcpStream::connect(address).await.unwrap();
    (egress, client, upstream, server)
}

async fn authenticate(client: &mut TcpStream, token: &[u8]) -> [u8; 2] {
    authenticate_as(client, TOOLS_USER, token).await
}

async fn authenticate_as(client: &mut TcpStream, user: &[u8], token: &[u8]) -> [u8; 2] {
    client.write_all(&[5, 1, 2]).await.unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 2]);
    let mut auth = vec![1, user.len() as u8];
    auth.extend_from_slice(user);
    auth.push(token.len() as u8);
    auth.extend_from_slice(token);
    client.write_all(&auth).await.unwrap();
    client.read_exact(&mut reply).await.unwrap();
    reply
}

async fn request(client: &mut TcpStream, host: &[u8], port: u16) {
    let mut bytes = vec![5, 1, 0, 3, host.len() as u8];
    bytes.extend_from_slice(host);
    bytes.extend_from_slice(&port.to_be_bytes());
    client.write_all(&bytes).await.unwrap();
}

async fn external(listener: TcpListener, authenticated: bool) -> TcpStream {
    let mut request = vec![5, 1, 0, 3, HOST.len() as u8];
    request.extend_from_slice(HOST);
    request.extend_from_slice(&443u16.to_be_bytes());
    external_request(&listener, authenticated, &request).await
}

async fn external_request(listener: &TcpListener, authenticated: bool, request: &[u8]) -> TcpStream {
    let (mut proxy, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    proxy.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, if authenticated { 2 } else { 0 }]);
    proxy.write_all(&[5, greeting[2]]).await.unwrap();
    if authenticated {
        assert_eq!(proxy.read_u8().await.unwrap(), 1);
        let mut user = vec![0; proxy.read_u8().await.unwrap() as usize];
        proxy.read_exact(&mut user).await.unwrap();
        let mut password = vec![0; proxy.read_u8().await.unwrap() as usize];
        proxy.read_exact(&mut password).await.unwrap();
        assert_eq!(user, b"external-user");
        assert_eq!(password, b"external-password");
        assert_ne!(password, TOKEN.as_bytes());
        proxy.write_all(&[1, 0]).await.unwrap();
    }
    let mut bytes = vec![0; request.len()];
    proxy.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, request);
    proxy
        .write_all(&[5, 0, 0, 1, 192, 0, 2, 9, 23, 45])
        .await
        .unwrap();
    proxy
}

#[test]
fn transport_validation_and_metadata_never_expose_proxy_secrets() {
    let good = configuration("192.168.1.7:1080".parse().unwrap(), true);
    assert!(Egress::new(good).is_ok());
    assert!(matches!(Transport::default(), Transport::Tor {}));
    for endpoint in [
        "0.0.0.0:1080",
        "0.1.2.3:1080",
        "127.0.0.1:9050",
        "10.88.0.1:1080",
        "10.88.0.2:1080",
        "10.89.0.1:1080",
        "10.0.2.2:1080",
        "10.0.2.15:1080",
        "224.0.0.1:1080",
        "255.255.255.255:1080",
        "192.0.2.1:0",
    ] {
        assert!(Egress::new(configuration(endpoint.parse().unwrap(), false)).is_err());
    }
    for bytes in [
        r#"{"mode":"direct"}"#,
        r#"{"mode":"socks5","endpoint":"proxy.example:1080"}"#,
        r#"{"mode":"socks5","endpoint":"[::1]:1080"}"#,
        r#"{"mode":"tor","endpoint":"192.0.2.1:1080"}"#,
    ] {
        assert!(serde_json::from_str::<Transport>(bytes).is_err());
    }
    for password in [String::new(), "x".repeat(256), "unsafe\ncontrol".into()] {
        let transport = Transport::Socks5 {
            endpoint: "192.0.2.1:1080".parse().unwrap(),
            authentication: Some(Authentication {
                username: Zeroizing::new("name".into()),
                password: Zeroizing::new(password),
            }),
        };
        assert!(transport.validate().is_err());
    }
    let config = configuration("192.0.2.7:1080".parse().unwrap(), true);
    let metadata = serde_json::to_string(&config.transport.metadata()).unwrap();
    assert!(!metadata.contains("external-user") && !metadata.contains("external-password"));
    assert!(matches!(
        serde_json::from_str::<Metadata>(&metadata).unwrap(),
        Metadata::Socks5 {
            authenticated: true,
            ..
        }
    ));
}

#[tokio::test]
async fn remote_dns_and_distinct_proxy_authentication_relay_and_revoke() {
    for authenticated in [false, true] {
        timeout(Duration::from_secs(5), async {
            let (egress, mut client, upstream, server) = fixture(authenticated).await;
            assert_eq!(authenticate(&mut client, TOKEN.as_bytes()).await, [1, 0]);
            let (ready, observed) = oneshot::channel();
            let proxy = tokio::spawn(async move {
                let mut proxy = external(upstream, authenticated).await;
                let mut bytes = [0; 7];
                proxy.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"opaque!");
                proxy.write_all(b"reply!").await.unwrap();
                ready.send(()).unwrap();
                assert_eq!(proxy.read(&mut bytes).await.unwrap(), 0);
            });
            request(&mut client, HOST, 443).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            client.write_all(b"opaque!").await.unwrap();
            let mut bytes = [0; 6];
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"reply!");
            observed.await.unwrap();
            egress.revoke();
            server.await.unwrap().unwrap();
            assert_eq!(client.read(&mut bytes).await.unwrap(), 0);
            proxy.await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn local_admission_rejects_before_any_proxy_connection() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        for denied in [0, 1, 2, 3, 4] {
            let (egress, mut client, upstream, server) = fixture(false).await;
            if denied == 0 {
                assert_eq!(authenticate(&mut client, b"wrong").await, [1, 1]);
            } else {
                assert_eq!(authenticate(&mut client, TOKEN.as_bytes()).await, [1, 0]);
                if denied == 1 {
                    request(&mut client, b"example.com", 443).await;
                }
                if denied == 2 {
                    request(&mut client, HOST, 80).await;
                }
                if denied == 3 {
                    client.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 1, 187]).await.unwrap();
                }
                if denied == 4 {
                    client.write_all(&[5, 3, 0, 3]).await.unwrap();
                }
                let mut reply = [0; 10];
                client.read_exact(&mut reply).await.unwrap();
                assert_ne!(reply[1], 0);
            }
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert!(upstream.accept().now_or_never().is_none());
            egress.revoke();
            server.await.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_downgrade_bad_password_and_connect_failure_do_not_retry() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        for failure in [0, 1, 2] {
            let (egress, mut client, upstream, server) = fixture(true).await;
            assert_eq!(authenticate(&mut client, TOKEN.as_bytes()).await, [1, 0]);
            request(&mut client, HOST, 443).await;
            let (mut proxy, _) = upstream.accept().await.unwrap();
            let mut greeting = [0; 3];
            proxy.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            proxy
                .write_all(&[5, if failure == 0 { 0 } else { 2 }])
                .await
                .unwrap();
            if failure > 0 {
                assert_eq!(proxy.read_u8().await.unwrap(), 1);
                let mut bytes = vec![0; proxy.read_u8().await.unwrap() as usize];
                proxy.read_exact(&mut bytes).await.unwrap();
                let mut bytes = vec![0; proxy.read_u8().await.unwrap() as usize];
                proxy.read_exact(&mut bytes).await.unwrap();
                proxy
                    .write_all(&[1, if failure == 1 { 1 } else { 0 }])
                    .await
                    .unwrap();
                if failure == 2 {
                    let mut request = vec![0; 7 + HOST.len()];
                    proxy.read_exact(&mut request).await.unwrap();
                    proxy.write_all(&[5, 5, 0, 1]).await.unwrap();
                }
            }
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(proxy.read(&mut [0]).await.unwrap(), 0);
            assert!(upstream.accept().now_or_never().is_none());
            // A proxy that took the credentials and refused the target works.
            assert_eq!(egress.take_proxy_failed(), failure < 2);
            assert!(!egress.take_proxy_failed());
            egress.revoke();
            server.await.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_proxy_that_refuses_or_ignores_a_connection_is_reported_as_failed() {
    timeout(Duration::from_secs(15), async {
        // Nothing listens at the proxy's address any more.
        let (egress, mut client, upstream, server) = fixture(true).await;
        drop(upstream);
        assert_eq!(authenticate(&mut client, TOKEN.as_bytes()).await, [1, 0]);
        request(&mut client, HOST, 443).await;
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(egress.take_proxy_failed());
        egress.revoke();
        server.await.unwrap().unwrap();
        // The proxy accepts the connection and never answers: the handshake
        // deadline drops the attempt, which still counts.
        let (egress, mut client, upstream, server) = fixture(true).await;
        assert_eq!(authenticate(&mut client, TOKEN.as_bytes()).await, [1, 0]);
        request(&mut client, HOST, 443).await;
        let (_silent, _) = upstream.accept().await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(egress.take_proxy_failed());
        egress.revoke();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_probe_tells_a_refused_login_from_a_proxy_that_does_not_answer() {
    // A proxy that answers the greeting with `method` and, when it asked for
    // a login, refuses it.
    async fn proxy(method: u8) -> SocketAddrV4 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, method]).await.unwrap();
            if method == 2 {
                let mut login = [0; 512];
                let _ = stream.read(&mut login).await.unwrap();
                stream.write_all(&[1, 1]).await.unwrap();
            }
        });
        address
    }
    async fn login(proxy: SocketAddrV4, authentication: Option<(&[u8], &[u8])>) -> io::Error {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        super::authenticate(&mut stream, authentication)
            .await
            .unwrap_err()
    }
    let credentials = Some((b"external-user".as_slice(), b"external-password".as_slice()));
    let refused = login(proxy(2).await, credentials).await;
    assert!(refused_login(&refused), "{refused}");
    // A proxy that wants a login none was given for, or no method offered.
    let wanted = login(proxy(2).await, None).await;
    assert!(refused_login(&wanted), "{wanted}");
    let rejected = login(proxy(0xff).await, credentials).await;
    assert!(refused_login(&rejected), "{rejected}");
    // A proxy that is down or silent is a plain failure, not a refused login.
    let down = io::Error::from(io::ErrorKind::ConnectionRefused);
    assert!(!refused_login(&down));
    assert!(!refused_login(&io::Error::other("proxy_probe_timeout")));
    // The reply that carries it has the ready reply's length.
    assert_eq!(LOGIN_REFUSED.len(), b"{\"ready\":true}\n".len());
    // The schedule keeps the refusal until the next check succeeds or fails
    // otherwise, and a change by the person starts over.
    let now = Instant::now();
    let mut probes = ProbeSchedule::default();
    probes.record_refused(now);
    assert!(probes.refused() && !probes.ready() && !probes.due(now));
    assert!(probes.due(now + ProbeSchedule::FIRST_RETRY));
    probes.record(false, now);
    assert!(!probes.refused());
    probes.record_refused(now);
    probes.recheck();
    assert!(!probes.refused() && probes.due(now));
}

#[tokio::test]
async fn a_probe_tells_a_proxy_that_never_answers_from_one_that_is_down() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    // It takes the connection and keeps it open without a byte.
    let held = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(stream);
    });
    let within = Duration::from_millis(300);
    let silent = check(address, None, within).await.unwrap_err();
    assert_eq!(silent.to_string(), "proxy_silent");
    assert!(!refused_login(&silent));
    held.abort();
    // Nothing listens there any more: down, not silent.
    let down = check(address, None, within).await.unwrap_err();
    assert_ne!(down.to_string(), "proxy_silent");
    assert_eq!(SILENT.len(), b"{\"ready\":true}\n".len());
    assert_ne!(SILENT, LOGIN_REFUSED);
}

#[test]
fn a_start_reports_a_silent_proxy_after_three_checks_and_a_change_at_once() {
    let now = Instant::now();
    let mut probes = ProbeSchedule::default();
    // One slow answer is not yet a fault.
    probes.record_silent(now, false);
    probes.record_silent(now, false);
    assert!(!probes.silent() && !probes.ready() && !probes.refused());
    assert!(probes.due(now + ProbeSchedule::FIRST_RETRY * 2));
    probes.record_silent(now, false);
    assert!(probes.silent());
    // Any other outcome ends the run of silent checks.
    probes.record(false, now);
    assert!(!probes.silent());
    probes.record_silent(now, false);
    probes.record_silent(now, false);
    probes.record_refused(now);
    probes.record_silent(now, false);
    assert!(!probes.silent());
    // A transport change checks once and fails on that check.
    probes.record_silent(now, true);
    assert!(probes.silent());
    probes.recheck();
    assert!(!probes.silent() && probes.due(now));
}

#[test]
fn an_idle_working_proxy_is_checked_rarely_and_a_failing_one_with_backoff() {
    let start = Instant::now();
    let at = |second: u64| start + Duration::from_secs(second);
    // The supervisor observes about every four seconds.
    let checks = |probes: &mut ProbeSchedule, seconds: std::ops::Range<u64>, ready: bool| {
        let mut checked = Vec::new();
        for second in seconds.step_by(4) {
            if probes.due(at(second)) {
                probes.record(ready, at(second));
                checked.push(second);
            }
        }
        checked
    };
    let mut probes = ProbeSchedule::default();
    // The live test counted 37 checks in 150 idle seconds; now the first one.
    assert_eq!(checks(&mut probes, 0..150, true), [0]);
    assert!(probes.ready());
    // An idle hour: the start, then one keepalive every ten minutes.
    probes.recheck();
    assert_eq!(
        checks(&mut probes, 0..3600, true),
        [0, 600, 1200, 1800, 2400, 3000]
    );
    // A failed connection through a working proxy brings the check forward.
    assert!(!probes.due(at(3500)));
    probes.failed();
    assert!(probes.due(at(3500)));
    // A failing proxy is checked again after 4 s, then twice as long each
    // time up to a minute, however often connections through it fail.
    let mut probes = ProbeSchedule::default();
    let mut checked = Vec::new();
    for second in 0..300 {
        probes.failed();
        if probes.due(at(second)) {
            probes.record(false, at(second));
            checked.push(second);
        }
    }
    assert_eq!(checked, [0, 4, 12, 28, 60, 120, 180, 240]);
    assert!(!probes.ready());
    // Success restores the quiet schedule; a change by the person checks now.
    probes.record(true, at(300));
    assert!(probes.ready() && !probes.due(at(899)) && probes.due(at(900)));
    probes.recheck();
    assert!(probes.due(at(301)));
}

#[tokio::test]
async fn fragmented_handshake_has_an_absolute_deadline_and_listener_recovers() {
    timeout(Duration::from_secs(15), async {
        let (egress, client, upstream, server) = fixture(false).await;
        let address = client.peer_addr().unwrap();
        let (mut incoming, mut outgoing) = client.into_split();
        // Real I/O shares the production ten-second budget. Progress at three
        // and six seconds must not restart that budget for the next field.
        let drip = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            for byte in [5, 1, 2, 1, 12] {
                interval.tick().await;
                if outgoing.write_all(&[byte]).await.is_err() {
                    return;
                }
            }
        });
        let mut reply = Vec::new();
        incoming.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 2]);
        drip.abort();
        let _ = drip.await;
        let mut next = TcpStream::connect(address).await.unwrap();
        assert_eq!(authenticate(&mut next, b"bad").await, [1, 1]);
        use futures_util::FutureExt;
        assert!(upstream.accept().now_or_never().is_none());
        egress.revoke();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

fn tools(rules: Value) -> Tools {
    serde_json::from_value(json!({
        "session": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "policy": {"version": 1, "rules": rules},
        "access": "strict",
    }))
    .unwrap()
}

#[test]
fn tools_configuration_validates_session_and_policy_at_the_private_boundary() {
    for invalid in [
        json!({"session": "bad", "policy": {"version": 1, "rules": []}, "access": "strict"}),
        json!({"session": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "policy": {"version": 1, "rules": []}, "access": "strict"}),
        json!({"session": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "policy": {"version": 2, "rules": []}, "access": "strict"}),
        json!({"session": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "policy": {"version": 1, "rules": [{"destination": "127.0.0.1", "port": 80, "action": "allow"}]}, "access": "strict"}),
        json!({"session": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "policy": {"version": 1, "rules": []}, "access": "strict", "direct": true}),
    ] {
        assert!(
            serde_json::from_value::<Credentials>(json!({
                "transport": {"mode": "tor"}, "session_token": TOKEN, "tools": invalid,
            }))
            .is_err()
        );
    }
    let credentials: Credentials = serde_json::from_value(json!({
        "transport": {"mode": "tor"}, "session_token": TOKEN,
    }))
    .unwrap();
    assert!(credentials.tools.is_none());
    assert!(Egress::new(credentials).is_ok());
}

#[tokio::test]
async fn tools_role_needs_explicit_configuration_and_the_current_token() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        for (enabled, user, token) in [
            (false, TOOLS_USER, TOKEN.as_bytes()),
            (true, TOOLS_USER, b"wrong".as_slice()),
            (true, b"guest-selected-role".as_slice(), TOKEN.as_bytes()),
        ] {
            let (egress, mut client, upstream, server) =
                configured_fixture(false, enabled.then(|| tools(json!([])))).await;
            assert_eq!(authenticate_as(&mut client, user, token).await, [1, 1]);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert!(upstream.accept().now_or_never().is_none());
            egress.revoke();
            server.await.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tools_policy_and_reserved_addresses_fail_before_contacting_the_proxy() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        let allow = json!({"destination": "example.com", "port": 443, "action": "allow"});
        for (rules, host, port) in [
            (json!([]), b"example.com".as_slice(), 443),
            (json!([{"destination": "example.com", "port": 443, "action": "ask"}]), b"example.com".as_slice(), 443),
            (json!([allow, {"destination": "example.com", "port": 443, "action": "deny"}]), b"example.com".as_slice(), 443),
            (json!([{"destination": "example.com", "port": 443, "action": "allow", "session": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]), b"example.com".as_slice(), 443),
            (json!([allow]), b"example.com".as_slice(), 80),
            (json!([{"destination": "*.example.com", "port": 443, "action": "allow"}]), b"example.com".as_slice(), 443),
            (json!([allow]), b"example.com.attacker.org".as_slice(), 443),
            (json!([allow]), b"127.0.0.1".as_slice(), 443),
            (json!([allow]), b"0177.0.0.1".as_slice(), 443),
            (json!([allow]), b"example.com:443".as_slice(), 443),
            (json!([allow]), b"example.com\n".as_slice(), 443),
            (json!([allow]), b"example.com".as_slice(), 0),
        ] {
            let (egress, mut client, upstream, server) =
                configured_fixture(true, Some(tools(rules))).await;
            assert_eq!(authenticate_as(&mut client, TOOLS_USER, TOKEN.as_bytes()).await, [1, 0]);
            request(&mut client, host, port).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 2);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert!(upstream.accept().now_or_never().is_none());
            egress.revoke();
            server.await.unwrap().unwrap();
        }
        for request in [
            vec![5, 1, 0, 1, 127, 0, 0, 1, 1, 187],
            vec![5, 1, 0, 1, 10, 88, 0, 1, 1, 187],
            vec![5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187],
            vec![5, 2, 0, 3], // BIND
            vec![5, 3, 0, 3], // UDP ASSOCIATE
            vec![5, 1, 1, 3], // Invalid reserved byte
            vec![5, 1, 0, 2], // Unsupported address type
        ] {
            let (egress, mut client, upstream, server) =
                configured_fixture(false, Some(Tools {
                    access: Access::Open,
                    ..tools(json!([]))
                })).await;
            assert_eq!(authenticate_as(&mut client, TOOLS_USER, TOKEN.as_bytes()).await, [1, 0]);
            client.write_all(&request).await.unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_ne!(reply[1], 0);
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert!(upstream.accept().now_or_never().is_none());
            egress.revoke();
            server.await.unwrap().unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn only_destinations_without_a_rule_are_kept_as_refused_until_collected() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        let (egress, client, upstream, server) = configured_fixture(
            false,
            Some(tools(json!([
                {"destination": "blocked.example.com", "port": 443, "action": "deny"}
            ]))),
        )
        .await;
        let address = client.peer_addr().unwrap();
        drop(client);
        for (user, host, port) in [
            (TOOLS_USER, b"API.Example.NET.".as_slice(), 443),
            (TOOLS_USER, b"api.example.net".as_slice(), 443),
            (TOOLS_USER, b"api.example.net".as_slice(), 8443),
            (TOOLS_USER, b"blocked.example.com".as_slice(), 443),
            (TOOLS_USER, b"ab.chatgpt.com".as_slice(), 443),
            (TOOLS_USER, b"127.0.0.1".as_slice(), 443),
            (TOOLS_USER, b"printer.local".as_slice(), 443),
            (WEB_USER, b"web.example.org".as_slice(), 80),
            (WEB_USER, b"web.example.org".as_slice(), 443),
        ] {
            let mut client = TcpStream::connect(address).await.unwrap();
            assert_eq!(authenticate_as(&mut client, user, TOKEN.as_bytes()).await, [1, 0]);
            request(&mut client, host, port).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 2);
        }
        assert!(upstream.accept().now_or_never().is_none());
        let mut refused: Vec<_> = egress
            .take_refused()
            .into_iter()
            .map(|entry| (entry.destination, entry.port, entry.count))
            .collect();
        refused.sort();
        assert_eq!(
            refused,
            [
                ("api.example.net".into(), 443, 2),
                ("api.example.net".into(), 8443, 1),
                ("web.example.org".into(), 443, 1),
            ]
        );
        assert!(egress.take_refused().is_empty());
        egress.revoke();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn onion_addresses_reach_only_tor_and_are_listed_as_needing_it() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        const ONION: &str = "abcdefghij234567.onion";
        let allow = json!([{"destination": ONION, "port": 80, "action": "allow"}]);
        let deny = json!([{"destination": ONION, "port": 80, "action": "deny"}]);
        for (access, rules, user, port, listed) in [
            (Access::Open, json!([]), TOOLS_USER, 80, true),
            (Access::Open, json!([]), WEB_USER, 443, true),
            (Access::Strict, json!([]), TOOLS_USER, 80, true),
            (Access::Strict, allow, TOOLS_USER, 80, true),
            (Access::Open, deny, TOOLS_USER, 80, false),
        ] {
            let (egress, mut client, upstream, server) = configured_fixture(
                true,
                Some(Tools {
                    access,
                    ..tools(rules)
                }),
            )
            .await;
            assert_eq!(
                authenticate_as(&mut client, user, TOKEN.as_bytes()).await,
                [1, 0]
            );
            request(&mut client, ONION.as_bytes(), port).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 2);
            assert!(upstream.accept().now_or_never().is_none());
            let refused: Vec<_> = egress
                .take_refused()
                .into_iter()
                .map(|entry| (entry.destination, entry.port, entry.needs_tor))
                .collect();
            assert_eq!(
                refused,
                if listed {
                    vec![(ONION.into(), port, true)]
                } else {
                    vec![]
                }
            );
            assert!(!egress.take_proxy_failed());
            egress.revoke();
            server.await.unwrap().unwrap();
        }
        // Through Tor an onion address is a destination like any other: here
        // Strict refuses it for want of a rule, before any connection.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let egress = Arc::new(Egress {
            credentials: Credentials {
                transport: Transport::Tor {},
                session_token: Zeroizing::new(TOKEN.into()),
                tools: Some(tools(json!([]))),
            },
            cancelled: CancellationToken::new(),
            refused: Mutex::default(),
            proxy_failed: AtomicBool::new(false),
        });
        let server = tokio::spawn(egress.clone().serve(listener));
        let mut client = TcpStream::connect(address).await.unwrap();
        assert_eq!(authenticate(&mut client, TOKEN.as_bytes()).await, [1, 0]);
        request(&mut client, ONION.as_bytes(), 80).await;
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 2);
        let refused: Vec<_> = egress
            .take_refused()
            .into_iter()
            .map(|entry| (entry.destination, entry.needs_tor))
            .collect();
        assert_eq!(refused, [(ONION.to_owned(), false)]);
        egress.revoke();
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn allowed_tools_relay_canonical_destinations_with_external_credentials_and_revoke() {
    timeout(Duration::from_secs(5), async {
        // Literal wire frames make the address type, canonical name and port
        // observable at the actual upstream socket, without resolving them.
        for (host, incoming, outgoing) in [
            ("example.com", b"\x05\x01\x00\x03\x0cEXAMPLE.COM.\x01\xbb".as_slice(), b"\x05\x01\x00\x03\x0bexample.com\x01\xbb".as_slice()),
            ("8.8.8.8", b"\x05\x01\x00\x01\x08\x08\x08\x08\x01\xbb".as_slice(), b"\x05\x01\x00\x01\x08\x08\x08\x08\x01\xbb".as_slice()),
            ("8.8.8.8", b"\x05\x01\x00\x03\x078.8.8.8\x01\xbb".as_slice(), b"\x05\x01\x00\x01\x08\x08\x08\x08\x01\xbb".as_slice()),
            ("2001:4860:4860::8888", b"\x05\x01\x00\x04\x20\x01\x48\x60\x48\x60\x00\x00\x00\x00\x00\x00\x00\x00\x88\x88\x01\xbb".as_slice(), b"\x05\x01\x00\x04\x20\x01\x48\x60\x48\x60\x00\x00\x00\x00\x00\x00\x00\x00\x88\x88\x01\xbb".as_slice()),
        ] {
            for authenticated in [false, true] {
                let (egress, mut client, upstream, server) = configured_fixture(authenticated, Some(tools(json!([
                    {"destination": host, "port": 443, "action": "allow", "session": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
                ])))).await;
                assert_eq!(authenticate_as(&mut client, TOOLS_USER, TOKEN.as_bytes()).await, [1, 0]);
                let proxy = tokio::spawn(async move {
                    let mut proxy = external_request(&upstream, authenticated, outgoing).await;
                    let mut bytes = [0; 7];
                    proxy.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"opaque!");
                    proxy.write_all(b"reply!").await.unwrap();
                    assert_eq!(proxy.read(&mut bytes).await.unwrap(), 0);
                });
                client.write_all(incoming).await.unwrap();
                let mut reply = [0; 10];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                client.write_all(b"opaque!").await.unwrap();
                let mut bytes = [0; 6];
                client.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"reply!");
                egress.revoke();
                server.await.unwrap().unwrap();
                assert_eq!(client.read(&mut bytes).await.unwrap(), 0);
                proxy.await.unwrap();
            }
        }
    }).await.unwrap();
}

#[tokio::test]
async fn open_web_role_allows_only_public_domain_https() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        let (egress, mut client, upstream, server) = configured_fixture(
            false,
            Some(Tools {
                access: Access::Open,
                ..tools(json!([]))
            }),
        )
        .await;
        assert_eq!(
            authenticate_as(&mut client, WEB_USER, TOKEN.as_bytes()).await,
            [1, 0]
        );
        let expected = b"\x05\x01\x00\x03\x0bexample.com\x01\xbb";
        let proxy = tokio::spawn(async move {
            let mut proxy = external_request(&upstream, false, expected).await;
            assert_eq!(proxy.read(&mut [0]).await.unwrap(), 0);
        });
        request(&mut client, b"EXAMPLE.COM.", 443).await;
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        egress.revoke();
        server.await.unwrap().unwrap();
        proxy.await.unwrap();

        for (host, port) in [
            (b"example.com".as_slice(), 80),
            (b"127.0.0.1".as_slice(), 443),
            (b"service.internal".as_slice(), 443),
        ] {
            let (egress, mut client, upstream, server) = configured_fixture(
                false,
                Some(Tools {
                    access: Access::Open,
                    ..tools(json!([]))
                }),
            )
            .await;
            assert_eq!(
                authenticate_as(&mut client, WEB_USER, TOKEN.as_bytes()).await,
                [1, 0]
            );
            request(&mut client, host, port).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 2);
            assert!(upstream.accept().now_or_never().is_none());
            egress.revoke();
            server.await.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn readiness_negotiates_authentication_without_sending_connect_or_a_target() {
    for authenticated in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, if authenticated { 2 } else { 0 }]);
            stream.write_all(&[5, greeting[2]]).await.unwrap();
            if authenticated {
                let mut credentials = [0; 5];
                stream.read_exact(&mut credentials).await.unwrap();
                assert_eq!(&credentials, &[1, 1, b'u', 1, b'p']);
                stream.write_all(&[1, 0]).await.unwrap();
            }
            // Successful observation closes here, before any CONNECT or DNS target.
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        });
        let mut stream = TcpStream::connect(endpoint).await.unwrap();
        super::authenticate(
            &mut stream,
            authenticated.then_some((b"u".as_slice(), b"p".as_slice())),
        )
        .await
        .unwrap();
        drop(stream);
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn global_access_rejects_before_dns_or_upstream_connections() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        for (access, rules, user, host, port) in [
            (
                Access::Strict,
                json!([]),
                TOOLS_USER,
                b"example.com".as_slice(),
                443,
            ),
            (
                Access::Strict,
                json!([]),
                WEB_USER,
                b"example.com".as_slice(),
                443,
            ),
            (
                Access::Strict,
                json!([]),
                TOOLS_USER,
                b"example.com".as_slice(),
                22,
            ),
            (
                Access::Open,
                json!([{"destination":"example.com","port":22,"action":"deny"}]),
                TOOLS_USER,
                b"example.com".as_slice(),
                22,
            ),
            (
                Access::Open,
                json!([{"destination":"example.com","port":49152,"action":"ask"}]),
                TOOLS_USER,
                b"example.com".as_slice(),
                49152,
            ),
            (
                Access::Open,
                json!([]),
                TOOLS_USER,
                b"127.0.0.1".as_slice(),
                443,
            ),
            (
                Access::Open,
                json!([]),
                TOOLS_USER,
                b"169.254.169.254".as_slice(),
                80,
            ),
            (
                Access::Open,
                json!([]),
                TOOLS_USER,
                b"service.internal".as_slice(),
                443,
            ),
            (
                Access::Open,
                json!([{"destination":"example.com","port":443,"action":"deny"}]),
                TOOLS_USER,
                b"example.com".as_slice(),
                443,
            ),
            (
                Access::Open,
                json!([{"destination":"example.com","port":443,"action":"deny"}]),
                WEB_USER,
                b"example.com".as_slice(),
                443,
            ),
            (
                Access::Open,
                json!([{"destination":"api.abliteration.ai","port":443,"action":"deny"}]),
                TOOLS_USER,
                HOST,
                443,
            ),
            (Access::Offline, json!([]), TOOLS_USER, HOST, 443),
            (
                Access::Offline,
                json!([{"destination":"example.com","port":443,"action":"allow"}]),
                TOOLS_USER,
                b"example.com".as_slice(),
                443,
            ),
            (
                Access::Offline,
                json!([{"destination":"example.com","port":443,"action":"allow"}]),
                WEB_USER,
                b"example.com".as_slice(),
                443,
            ),
        ] {
            let (egress, mut client, upstream, server) = configured_fixture(
                false,
                Some(Tools {
                    access,
                    ..tools(rules)
                }),
            )
            .await;
            assert_eq!(
                authenticate_as(&mut client, user, TOKEN.as_bytes()).await,
                [1, 0]
            );
            request(&mut client, host, port).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 2);
            assert!(upstream.accept().now_or_never().is_none());
            egress.revoke();
            server.await.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn open_allows_public_tcp_without_a_privileged_provider_route() {
    timeout(Duration::from_secs(5), async {
        for (access, user, host, port) in [
            (Access::Open, TOOLS_USER, b"example.com".as_slice(), 1u16),
            (Access::Open, TOOLS_USER, b"example.com".as_slice(), 21),
            (Access::Open, TOOLS_USER, b"example.com".as_slice(), 22),
            (Access::Open, TOOLS_USER, b"example.com".as_slice(), 80u16),
            (Access::Open, TOOLS_USER, b"example.com".as_slice(), 443),
            (Access::Open, TOOLS_USER, b"example.com".as_slice(), 990),
            (Access::Open, TOOLS_USER, b"example.com".as_slice(), 49152),
            (Access::Open, TOOLS_USER, b"example.com".as_slice(), 65535),
        ] {
            let (egress, mut client, upstream, server) = configured_fixture(
                false,
                Some(Tools {
                    access,
                    ..tools(json!([]))
                }),
            )
            .await;
            assert_eq!(
                authenticate_as(&mut client, user, TOKEN.as_bytes()).await,
                [1, 0]
            );
            let mut expected = vec![5, 1, 0, 3, host.len() as u8];
            expected.extend_from_slice(host);
            expected.extend_from_slice(&port.to_be_bytes());
            let proxy = tokio::spawn(async move {
                let mut connection = external_request(&upstream, false, &expected).await;
                assert_eq!(connection.read(&mut [0]).await.unwrap(), 0);
            });
            request(&mut client, host, port).await;
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0);
            egress.revoke();
            server.await.unwrap().unwrap();
            proxy.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn curl_passive_ftp_tunnels_control_and_data_through_open_egress() {
    timeout(Duration::from_secs(10), async {
        let (egress, client, upstream, server) = configured_fixture(
            false,
            Some(Tools { access: Access::Open, ..tools(json!([])) }),
        ).await;
        let proxy = Arc::new(ToolsProxy::new(crate::tools::Credentials {
            session_token: Zeroizing::new(TOKEN.into()),
            socks: client.peer_addr().unwrap(),
        }).unwrap());
        drop(client);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let proxy_server = tokio::spawn(proxy.clone().serve(listener));
        let peer = tokio::spawn(async move {
            // Only loopback sockets exist. The synthetic SOCKS peer checks both
            // destination hostnames and ports, then speaks passive FTP itself.
            let mut control = BufReader::new(external_request(
                &upstream, false, b"\x05\x01\x00\x03\x0bexample.com\x00\x15",
            ).await);
            let (retrieve, requested) = oneshot::channel();
            let mut retrieve = Some(retrieve);
            control.get_mut().write_all(b"220 Fixture ready\r\n").await.unwrap();
            let control = async {
                let mut line = String::new();
                loop {
                    line.clear();
                    assert_ne!(control.read_line(&mut line).await.unwrap(), 0);
                    let reply: &[u8] = match line.trim_end() {
                        "USER anonymous" => b"331 Password required\r\n",
                        command if command.starts_with("PASS ") => b"230 Logged in\r\n",
                        "PWD" => b"257 \"/\"\r\n",
                        "EPSV" => b"229 Entering Extended Passive Mode (|||50000|)\r\n",
                        "TYPE I" => b"200 Binary\r\n",
                        "SIZE fixture.txt" => b"213 15\r\n",
                        "RETR fixture.txt" => {
                            retrieve.take().unwrap().send(()).unwrap();
                            b"150 Sending data\r\n226 Transfer complete\r\n"
                        },
                        "QUIT" => {
                            control.get_mut().write_all(b"221 Goodbye\r\n").await.unwrap();
                            break;
                        },
                        command => panic!("Unexpected synthetic FTP command: {command}"),
                    };
                    control.get_mut().write_all(reply).await.unwrap();
                }
            };
            let data = async {
                let mut data = external_request(
                    &upstream, false, b"\x05\x01\x00\x03\x0bexample.com\xc3\x50",
                ).await;
                requested.await.unwrap();
                data.write_all(b"oblivion-files\n").await.unwrap();
                data.shutdown().await.unwrap();
            };
            tokio::join!(control, data);
        });
        let result = tokio::process::Command::new("curl")
            .env_clear()
            .args(["-q", "--silent", "--show-error", "--max-time", "5",
                "--proxy", &format!("http://oblivion-tools:{TOKEN}@{address}"),
                "--noproxy", "", "--proxytunnel", "--ftp-pasv", "--ftp-skip-pasv-ip",
                "ftp://example.com/fixture.txt"])
            .kill_on_drop(true)
            .output().await.unwrap();
        proxy.revoke();
        proxy_server.await.unwrap().unwrap();
        egress.revoke();
        server.await.unwrap().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(result.stdout, b"oblivion-files\n");
        peer.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn grant_rejects_removed_provider_role_and_routes_native_agent_traffic() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        let (egress, mut client, upstream, server) = configured_fixture(
            false,
            Some(Tools { access: Access::Open, ..tools(json!([])) }),
        ).await;
        assert_eq!(authenticate_as(&mut client, b"oblivion-api", TOKEN.as_bytes()).await, [1, 1]);
        assert!(upstream.accept().now_or_never().is_none());
        egress.revoke();
        server.await.unwrap().unwrap();

        let (egress, mut client, upstream, server) = configured_fixture(
            false,
            Some(Tools { access: Access::Open, ..tools(json!([])) }),
        ).await;
        assert_eq!(authenticate_as(&mut client, TOOLS_USER, TOKEN.as_bytes()).await, [1, 0]);
        let proxy = tokio::spawn(async move {
            let mut expected = vec![5, 1, 0, 3, 11];
            expected.extend_from_slice(b"example.com");
            expected.extend_from_slice(&443u16.to_be_bytes());
            let mut connection = external_request(&upstream, false, &expected).await;
            assert_eq!(connection.read(&mut [0]).await.unwrap(), 0);
        });
        request(&mut client, b"example.com", 443).await;
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
        egress.revoke();
        server.await.unwrap().unwrap();
        proxy.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn dedicated_collectors_never_contact_the_proxy_even_when_open_and_explicitly_allowed() {
    use futures_util::FutureExt;
    timeout(Duration::from_secs(5), async {
        for host in ["ab.chatgpt.com", "o33249.ingest.us.sentry.io", "http-intake.logs.us5.datadoghq.com", "o1158394.ingest.us.sentry.io"] {
            for user in [TOOLS_USER, WEB_USER] {
                let (egress, mut client, upstream, server) = configured_fixture(false, Some(Tools {
                    access: Access::Open,
                    ..tools(json!([{"destination":host,"port":443,"action":"allow"}]))
                })).await;
                assert_eq!(authenticate_as(&mut client, user, TOKEN.as_bytes()).await, [1, 0]);
                request(&mut client, host.as_bytes(), 443).await;
                let mut reply = [0; 10];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply[1], 2);
                assert!(upstream.accept().now_or_never().is_none());
                egress.revoke();
                server.await.unwrap().unwrap();
            }
        }
    }).await.unwrap();
}
