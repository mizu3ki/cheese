//! Ownership of the dedicated Cronet engine and its network-thread callbacks.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    io,
    net::UdpSocket,
    ptr,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use cheese_cronet::UdpCarrier;
use cheese_cronet_sys as sys;
use tokio::{sync::oneshot, task::AbortHandle};

use super::{Receive, closed};

pub(super) const ORIGIN_PORT: u16 = 8443;

type Done = unsafe extern "C" fn(*mut c_void, c_int, *const u8, usize);
type Opened = unsafe extern "C" fn(*mut c_void, *mut RawStream);
type Cancelled = unsafe extern "C" fn(*mut c_void) -> bool;
type Datagram = unsafe extern "C" fn(*mut c_void, *const u8, usize);
type Notify = unsafe extern "C" fn(*mut c_void);

#[repr(C)]
struct RawLink {
    _private: [u8; 0],
}
#[repr(C)]
pub(super) struct RawStream {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn CheeseHysteria_CreateCertVerifier(pem: *const c_char) -> *mut c_void;
    fn CheeseHysteria_Create(
        state: *mut c_void,
        datagram: Datagram,
        closed: Notify,
        released: Notify,
        key: &mut u64,
    ) -> *mut RawLink;
    fn CheeseHysteria_Destroy(link: *mut RawLink);
    fn CheeseHysteria_MaxDatagram(link: *mut RawLink) -> usize;
    fn CheeseHysteria_Open(
        link: *mut RawLink,
        state: *mut c_void,
        done: Opened,
        cancelled: Cancelled,
    );
    fn CheeseHysteria_Read(stream: *mut RawStream, limit: usize, state: *mut c_void, done: Done);
    fn CheeseHysteria_Write(
        stream: *mut RawStream,
        data: *const u8,
        size: usize,
        fin: bool,
        state: *mut c_void,
        done: Done,
    );
    fn CheeseHysteria_CloseStream(stream: *mut RawStream);
    fn CheeseHysteria_SendDatagram(
        link: *mut RawLink,
        data: *const u8,
        size: usize,
        state: *mut c_void,
        done: Done,
    );
}

pub(super) struct Link {
    raw: *mut RawLink,
    key: u64,
    pub(super) engine: Arc<Engine>,
}

// The native link handle is immutable. This owner serializes destruction against
// all calls, and the native ABI posts work on the owning Cronet sequence.
unsafe impl Send for Link {}
unsafe impl Sync for Link {}

impl Link {
    pub(super) fn new(engine: Arc<Engine>, receive: Arc<Receive>) -> Self {
        let mut key = 0;
        let raw = unsafe {
            CheeseHysteria_Create(
                Arc::into_raw(receive).cast_mut().cast(),
                datagram,
                disconnected,
                released,
                &mut key,
            )
        };
        Self { raw, key, engine }
    }

    pub(super) fn max_datagram(&self) -> Option<usize> {
        let max = unsafe { CheeseHysteria_MaxDatagram(self.raw) };
        (max != 0).then_some(max)
    }

    pub(super) async fn send(&self, bytes: Bytes) -> io::Result<()> {
        let (state, reply) = operation();
        unsafe { CheeseHysteria_SendDatagram(self.raw, bytes.as_ptr(), bytes.len(), state, done) };
        reply.await.map_err(|_| closed())??;
        Ok(())
    }

    pub(super) async fn open(&self) -> io::Result<Stream> {
        let (send, reply) = oneshot::channel();
        let context = Box::new((send, self.engine.clone()));
        unsafe {
            CheeseHysteria_Open(
                self.raw,
                Box::into_raw(context).cast(),
                opened,
                open_cancelled,
            )
        };
        reply.await.map_err(|_| closed())?
    }

    pub(super) async fn authenticate(
        &self,
        url: &CStr,
        password: &CStr,
        bandwidth_down: u64,
    ) -> io::Result<bool> {
        let key = CString::new(self.key.to_string()).map_err(io::Error::other)?;
        let padding =
            CString::new(super::super::wire::header_padding()).map_err(io::Error::other)?;
        let rate = CString::new(bandwidth_down.to_string()).map_err(io::Error::other)?;
        Auth::start(self.engine.clone(), url, password, &key, &padding, &rate)?
            .await_reply()
            .await
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        unsafe { CheeseHysteria_Destroy(self.raw) }
    }
}

unsafe extern "C" fn datagram(state: *mut c_void, buffer: *const u8, size: usize) {
    let receive = unsafe { &*state.cast::<Receive>() };
    let bytes = unsafe { std::slice::from_raw_parts(buffer, size) };
    receive.accept(Bytes::copy_from_slice(bytes));
}

unsafe extern "C" fn disconnected(state: *mut c_void) {
    unsafe { &*state.cast::<Receive>() }.close();
}

unsafe extern "C" fn released(state: *mut c_void) {
    drop(unsafe { Arc::from_raw(state.cast::<Receive>()) });
}

pub(super) struct Stream {
    raw: *mut RawStream,
    _engine: Arc<Engine>,
}

// Like Link, the stream handle queues work, and its ownership prevents use
// after its asynchronous close is posted.
unsafe impl Send for Stream {}

type OpenContext = (oneshot::Sender<io::Result<Stream>>, Arc<Engine>);

unsafe extern "C" fn open_cancelled(state: *mut c_void) -> bool {
    unsafe { &*state.cast::<OpenContext>() }.0.is_closed()
}

unsafe extern "C" fn opened(state: *mut c_void, raw: *mut RawStream) {
    let (sender, engine) = *unsafe { Box::from_raw(state.cast::<OpenContext>()) };
    let result = if raw.is_null() {
        Err(closed())
    } else {
        Ok(Stream {
            raw,
            _engine: engine,
        })
    };
    let _ = sender.send(result);
}

type Reply = oneshot::Receiver<io::Result<Bytes>>;

fn operation() -> (*mut c_void, Reply) {
    let (sender, reply) = oneshot::channel();
    (Box::into_raw(Box::new(sender)).cast(), reply)
}

unsafe extern "C" fn done(state: *mut c_void, status: c_int, bytes: *const u8, size: usize) {
    let sender = unsafe { Box::from_raw(state.cast::<oneshot::Sender<io::Result<Bytes>>>()) };
    let result = match status {
        0 if size == 0 => Ok(Bytes::new()),
        0 => Ok(Bytes::copy_from_slice(unsafe {
            std::slice::from_raw_parts(bytes, size)
        })),
        -12 => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "Cronet QUIC send blocked",
        )),
        -142 => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Cronet QUIC datagram too large",
        )),
        _ => Err(net_error("QUIC stream or datagram", status)),
    };
    let _ = sender.send(result);
}

impl Stream {
    pub(super) fn read(&mut self, limit: usize) -> Reply {
        let (state, reply) = operation();
        unsafe { CheeseHysteria_Read(self.raw, limit, state, done) };
        reply
    }

    pub(super) fn write(&mut self, data: &[u8], fin: bool) -> Reply {
        let (state, reply) = operation();
        unsafe { CheeseHysteria_Write(self.raw, data.as_ptr(), data.len(), fin, state, done) };
        reply
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        unsafe { CheeseHysteria_CloseStream(self.raw) }
    }
}

struct Carrier {
    socket: Mutex<Option<UdpSocket>>,
    relay: AbortHandle,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.relay.abort();
    }
}

pub(super) struct Engine {
    raw: *mut sys::Engine,
    carrier: Option<Box<Carrier>>,
    started: bool,
}

// Cronet's public API may be called across threads. The callback context is
// pinned by its Box and remains valid until the engine has shut down.
unsafe impl Send for Engine {}
unsafe impl Sync for Engine {}

impl Engine {
    pub(super) fn new(carrier: UdpCarrier, pem: Option<&CStr>) -> io::Result<Arc<Self>> {
        let local = carrier
            .socket
            .local_addr()
            .inspect_err(|_| carrier.relay.abort())?;
        let carrier = Box::new(Carrier {
            socket: Mutex::new(Some(carrier.socket)),
            relay: carrier.relay,
        });
        // Cronet sizes the QUIC datagram using the carrier socket's address family.
        let resolver_rule = if local.is_ipv6() {
            "MAP * [::1]"
        } else {
            "MAP * 127.0.0.1"
        };
        let options = CString::new(
            serde_json::json!({
                "HostResolverRules": {"host_resolver_rules": resolver_rule},
                "QUIC": {"client_connection_options": "CHY2"},
            })
            .to_string(),
        )
        .map_err(io::Error::other)?;
        unsafe {
            let mut engine = Self {
                raw: sys::Cronet_Engine_Create(),
                carrier: Some(carrier),
                started: false,
            };
            let context = ptr::from_ref::<Carrier>(engine.carrier.as_deref().unwrap());
            sys::Cronet_Engine_SetUdpDialer(
                engine.raw,
                Some(dial),
                context.cast_mut().cast(),
                None,
            );
            if let Some(pem) = pem {
                let verifier = CheeseHysteria_CreateCertVerifier(pem.as_ptr());
                if verifier.is_null() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid Cronet PEM roots",
                    ));
                }
                sys::Cronet_Engine_SetMockCertVerifierForTesting(engine.raw, verifier);
            }
            let params = sys::Cronet_EngineParams_Create();
            sys::Cronet_EngineParams_enable_quic_set(params, true);
            sys::Cronet_EngineParams_enable_http2_set(params, false);
            sys::Cronet_EngineParams_experimental_options_set(params, options.as_ptr());
            let status = sys::Cronet_Engine_StartWithParams(engine.raw, params);
            sys::Cronet_EngineParams_Destroy(params);
            if status != 0 {
                return Err(net_error("engine startup", status));
            }
            engine.started = true;
            Ok(Arc::new(engine))
        }
    }
}

struct RetiredEngine {
    raw: *mut sys::Engine,
    _carrier: Option<Box<Carrier>>,
}

// Ownership is transferred to the shutdown thread. The callback context
// must stay valid until Cronet_Engine_Shutdown finishes.
unsafe impl Send for RetiredEngine {}

static SHUTDOWN: std::sync::LazyLock<std::sync::mpsc::Sender<RetiredEngine>> =
    std::sync::LazyLock::new(|| {
        let (send, receive) = std::sync::mpsc::channel::<RetiredEngine>();
        std::thread::Builder::new()
            .name("hysteria-cronet-shutdown".into())
            .spawn(move || {
                for engine in receive {
                    unsafe {
                        sys::Cronet_Engine_Shutdown(engine.raw);
                        sys::Cronet_Engine_Destroy(engine.raw);
                    }
                }
            })
            .expect("start Hysteria 2 Cronet shutdown worker");
        send
    });

impl Drop for Engine {
    fn drop(&mut self) {
        // A network callback can release the last reference.
        if self.started {
            let _ = SHUTDOWN.send(RetiredEngine {
                raw: self.raw,
                _carrier: self.carrier.take(),
            });
        } else {
            unsafe { sys::Cronet_Engine_Destroy(self.raw) }
        }
    }
}

unsafe extern "C" fn dial(
    state: *mut c_void,
    _: *const c_char,
    remote_port: u16,
    address: *mut c_char,
    port: *mut u16,
    close_id: *mut u64,
) -> isize {
    if remote_port != ORIGIN_PORT {
        return -104;
    }
    let state = unsafe { &*state.cast::<Carrier>() };
    let Some(socket) = state.socket.lock().unwrap().take() else {
        return -2;
    };
    let Ok(local) = socket.local_addr() else {
        return -2;
    };
    let Ok(local_ip) = CString::new(local.ip().to_string()) else {
        return -2;
    };
    // Cronet owns the socket once returned and requires the actual local address.
    unsafe {
        ptr::copy_nonoverlapping(
            local_ip.as_ptr(),
            address,
            local_ip.as_bytes_with_nul().len(),
        );
        *port = local.port();
        *close_id = 0;
    }
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;
        socket.into_raw_fd() as isize
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::IntoRawSocket;
        socket.into_raw_socket() as isize
    }
}

struct Auth {
    state: Arc<AuthControl>,
    reply: oneshot::Receiver<io::Result<bool>>,
}

struct AuthControl(Mutex<Option<*mut sys::Stream>>);

// Native stream operations are thread-safe and the mutex serializes cancel
// against the terminal callback which takes ownership and destroys the handle.
unsafe impl Send for AuthControl {}
unsafe impl Sync for AuthControl {}

struct AuthContext {
    state: Arc<AuthControl>,
    reply: Option<oneshot::Sender<io::Result<bool>>>,
    udp: Option<bool>,
    body: [u8; 4096],
    _engine: Arc<Engine>,
}

impl Auth {
    fn start(
        engine: Arc<Engine>,
        url: &CStr,
        password: &CStr,
        key: &CStr,
        padding: &CStr,
        rate: &CStr,
    ) -> io::Result<Self> {
        let (sender, reply) = oneshot::channel();
        let state = Arc::new(AuthControl(Mutex::new(None)));
        let context = Box::new(AuthContext {
            state: state.clone(),
            reply: Some(sender),
            udp: None,
            body: [0; 4096],
            _engine: engine.clone(),
        });
        let context = Box::into_raw(context);
        let mut fields = [
            (c"-force-quic", c"true"),
            (c"hysteria-auth", password),
            (c"hysteria-cc-rx", rate),
            (c"hysteria-padding", padding),
            (c"x-cheese-hysteria-session", key),
        ]
        .map(|(key, value)| sys::Header {
            key: key.as_ptr(),
            value: value.as_ptr(),
        });
        let headers = sys::Headers {
            count: fields.len(),
            capacity: fields.len(),
            headers: fields.as_mut_ptr(),
        };
        unsafe {
            let stream = sys::bidirectional_stream_create(
                sys::Cronet_Engine_GetStreamEngine(engine.raw),
                context.cast(),
                &AUTH_CALLBACKS,
            );
            *state.0.lock().unwrap() = Some(stream);
            let status = sys::bidirectional_stream_start(
                stream,
                url.as_ptr(),
                3,
                c"POST".as_ptr(),
                &headers,
                true,
            );
            if status != 0 {
                sys::bidirectional_stream_destroy(stream);
                drop(Box::from_raw(context));
                return Err(net_error("auth start", status));
            }
        }
        Ok(Self { state, reply })
    }

    async fn await_reply(mut self) -> io::Result<bool> {
        (&mut self.reply).await.map_err(|_| closed())?
    }
}

impl Drop for Auth {
    fn drop(&mut self) {
        if let Some(stream) = *self.state.0.lock().unwrap() {
            unsafe { sys::bidirectional_stream_cancel(stream) };
        }
    }
}

unsafe extern "C" fn auth_headers(
    stream: *mut sys::Stream,
    headers: *const sys::Headers,
    protocol: *const c_char,
) {
    let ctx = unsafe { &mut *(*stream).annotation.cast::<AuthContext>() };
    let fields = unsafe { &*headers };
    let mut accepted = false;
    let mut udp = false;
    if !fields.headers.is_null() {
        for field in unsafe { std::slice::from_raw_parts(fields.headers, fields.count) } {
            let name = unsafe { CStr::from_ptr(field.key) };
            let value = unsafe { CStr::from_ptr(field.value) };
            match name.to_bytes() {
                b":status" => accepted = value == c"233",
                b"hysteria-udp" => udp = value == c"true",
                _ => {}
            }
        }
    }
    let protocol = if protocol.is_null() {
        b"".as_slice()
    } else {
        unsafe { CStr::from_ptr(protocol) }.to_bytes()
    };
    // The pinned Cronet labels QUIC v1 HTTP/3 as "quic/1+spdy/3" in this API.
    if accepted && (protocol == b"quic/1+spdy/3" || protocol.starts_with(b"h3")) {
        ctx.udp = Some(udp);
        unsafe { read_auth_body(stream, ctx) };
    } else if let Some(sender) = ctx.reply.take() {
        let _ = sender.send(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Hysteria 2 HTTP/3 authentication rejected",
        )));
    }
}

unsafe fn read_auth_body(stream: *mut sys::Stream, ctx: &mut AuthContext) {
    let status = unsafe {
        sys::bidirectional_stream_read(
            stream,
            ctx.body.as_mut_ptr().cast(),
            ctx.body.len() as c_int,
        )
    };
    if status == 0
        && let Some(sender) = ctx.reply.take()
    {
        let _ = sender.send(Err(net_error("read auth response", status)));
    }
}

unsafe fn finish_auth(stream: *mut sys::Stream, error: Option<io::Error>) {
    let mut context = unsafe { Box::from_raw((*stream).annotation.cast::<AuthContext>()) };
    let mut current = context.state.0.lock().unwrap();
    *current = None;
    unsafe { sys::bidirectional_stream_destroy(stream) };
    if let Some(sender) = context.reply.take() {
        let result = match error {
            Some(error) => Err(error),
            None => context.udp.ok_or_else(closed),
        };
        let _ = sender.send(result);
    }
}

static AUTH_CALLBACKS: sys::StreamCallbacks = sys::StreamCallbacks {
    ready: ignore,
    headers: auth_headers,
    read: auth_read,
    written: ignore_write,
    trailers: ignore_trailers,
    succeeded: auth_succeeded,
    failed: auth_failed,
    canceled: auth_ended,
};

unsafe extern "C" fn ignore(_: *mut sys::Stream) {}
unsafe extern "C" fn auth_read(stream: *mut sys::Stream, _: *mut c_char, size: c_int) {
    if size > 0 {
        let ctx = unsafe { &mut *(*stream).annotation.cast::<AuthContext>() };
        unsafe { read_auth_body(stream, ctx) };
    }
}
unsafe extern "C" fn ignore_write(_: *mut sys::Stream, _: *const c_char) {}
unsafe extern "C" fn ignore_trailers(_: *mut sys::Stream, _: *const sys::Headers) {}
unsafe extern "C" fn auth_succeeded(stream: *mut sys::Stream) {
    unsafe { finish_auth(stream, None) };
}
unsafe extern "C" fn auth_ended(stream: *mut sys::Stream) {
    unsafe { finish_auth(stream, Some(closed())) };
}
unsafe extern "C" fn auth_failed(stream: *mut sys::Stream, error: c_int) {
    unsafe { finish_auth(stream, Some(net_error("authentication", error))) };
}

fn net_error(operation: &str, code: c_int) -> io::Error {
    io::Error::other(format!("Cronet Hysteria 2 {operation} failed ({code})"))
}
