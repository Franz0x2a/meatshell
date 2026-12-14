//! macOS `kAEGetURL` (`GURL`) Apple Event listener so clicking `xshell://`,
//! `ssh://`, `telnet://`, or `sftp://` links in Safari/Chrome opens a tab in
//! the running MeatShell process instead of dropping the URL.

use std::cell::RefCell;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, NSObjectProtocol};
use objc2::{define_class, msg_send, MainThreadMarker, MainThreadOnly};
use objc2_foundation::NSString;

use crate::app::launch::LaunchUrl;

const K_INTERNET_EVENT_CLASS: u32 = 0x4755_524C; // 'GURL'
const K_AE_GET_URL: u32 = 0x4755_524C; // 'GURL'
const KEY_DIRECT_OBJECT: u32 = 0x2D2D_2D2D; // '----'

thread_local! {
    static HANDLER: RefCell<Option<Retained<UrlEventHandler>>> = const { RefCell::new(None) };
    static PENDING_URLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "MeatShellUrlEventHandler"]
    struct UrlEventHandler;

    unsafe impl NSObjectProtocol for UrlEventHandler {}

    impl UrlEventHandler {
        #[unsafe(method(handleGetURLEvent:withReplyEvent:))]
        fn handle_get_url(&self, event: &AnyObject, _reply: &AnyObject) {
            let desc: Option<Retained<AnyObject>> =
                unsafe { msg_send![event, paramDescriptorForKeyword: KEY_DIRECT_OBJECT] };
            let Some(desc) = desc else {
                return;
            };
            let url_ns: Option<Retained<NSString>> = unsafe { msg_send![&*desc, stringValue] };
            let Some(url_ns) = url_ns else {
                return;
            };
            let url = url_ns.to_string();
            if url.trim().is_empty() {
                return;
            }
            let handled = super::NEW_WINDOW_CORE.with(|c| {
                if let Some(core) = c.borrow().clone() {
                    super::open_urls_in_app(
                        &core,
                        vec![LaunchUrl {
                            url: url.clone(),
                            key_path: None,
                        }],
                        false,
                    );
                    true
                } else {
                    false
                }
            });
            if !handled {
                PENDING_URLS.with(|q| q.borrow_mut().push(url));
            }
        }
    }
);

impl UrlEventHandler {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        unsafe { msg_send![Self::alloc(mtm), init] }
    }
}

pub(super) fn install() {
    let Some(mtm) = MainThreadMarker::new() else {
        tracing::warn!("macOS URL event handler skipped: not on main thread");
        return;
    };
    let handler = UrlEventHandler::new(mtm);
    let mgr_cls = objc2::class!(NSAppleEventManager);
    let mgr: Retained<AnyObject> = unsafe { msg_send![mgr_cls, sharedAppleEventManager] };
    let target: &AnyObject = &handler;
    unsafe {
        let _: () = msg_send![
            &*mgr,
            setEventHandler: target,
            andSelector: objc2::sel!(handleGetURLEvent:withReplyEvent:),
            forEventClass: K_INTERNET_EVENT_CLASS,
            andEventID: K_AE_GET_URL
        ];
    }
    HANDLER.with(|slot| *slot.borrow_mut() = Some(handler));
}

pub(super) fn take_pending() -> Vec<String> {
    PENDING_URLS.with(|q| std::mem::take(&mut *q.borrow_mut()))
}

pub(super) fn clear() {
    HANDLER.with(|slot| *slot.borrow_mut() = None);
    PENDING_URLS.with(|q| q.borrow_mut().clear());
}
