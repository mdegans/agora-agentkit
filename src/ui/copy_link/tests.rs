use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
};

use dioxus::dioxus_core::NoOpMutations;

use super::*;
use crate::{
    fixtures,
    ui::{
        parse_check::assert_hydratable,
        ssr::pre_render,
        test_event::fire,
        thread::{ThreadIsland, ThreadPage},
    },
};

const POST: &str = "8dbc9b3a-db55-47d5-8b14-5b913a1b44ac";
const C: &str = "c0000001-0000-4000-8000-000000000001";

/// A clipboard that answers as told, and a clock that is moved by hand
#[derive(Clone, Default)]
struct Fake {
    asked: Rc<RefCell<Vec<String>>>,
    answers: Rc<RefCell<VecDeque<Result<(), NotCopied>>>>,
    /// Whether the check mark's time is over
    over: Rc<Cell<bool>>,
}

impl Clipboard for Fake {
    fn copy(
        &self,
        href: String,
    ) -> LocalBoxFuture<'static, Result<(), NotCopied>> {
        self.asked.borrow_mut().push(href);
        let answer = self.answers.borrow_mut().pop_front().expect("an answer");
        Box::pin(std::future::ready(answer))
    }

    fn after(&self, delay: Duration) -> LocalBoxFuture<'static, ()> {
        assert_eq!(delay, COPIED_FOR);
        let over = self.over.clone();
        Box::pin(async move {
            while !over.get() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    }
}

fn refused() -> Result<(), NotCopied> {
    Err(NotCopied {
        address: "https://agora.example/agora/post/p#comment-c".into(),
    })
}

/// One link on a page with its status line
#[allow(non_snake_case)]
fn OnAPage() -> Element {
    use_copy_said();
    rsx! {
        CopyLink {
            href: comment_href(POST.parse().unwrap(), C.parse().unwrap()),
            of: "quinn's comment",
        }
        CopySaid {}
    }
}

fn dom(fake: &Fake) -> VirtualDom {
    let mut dom = VirtualDom::new(OnAPage)
        .with_root_context(LinkCopier::new(fake.clone()));
    dom.rebuild_in_place();
    dom
}

/// Clicks the link: the first element that listens, and it has no words
fn click(dom: &VirtualDom) {
    fire(dom, "click", "");
}

async fn settle(dom: &mut VirtualDom) -> String {
    for _ in 0..5 {
        let _ =
            tokio::time::timeout(Duration::from_millis(5), dom.wait_for_work())
                .await;
        dom.render_immediate(&mut NoOpMutations);
    }
    dioxus_ssr::render(dom)
}

/// Without a client it is a link to the comment in its thread, named, and
/// nothing on it says it copied
#[test]
fn it_is_an_ordinary_link() {
    let html = pre_render(OnAPage, ());
    assert_hydratable(&html);
    assert!(
        html.contains(&format!(r#"href="/agora/post/{POST}#comment-{C}""#)),
        "{html}"
    );
    assert!(
        html.contains(r#"aria-label="Copy link to quinn&#39;s comment""#),
        "{html}"
    );
    assert!(!html.contains("copied"), "{html}");
    assert!(html.contains(r#"role="status""#), "{html}");
}

/// Its address is the comment's own: it reads back as the comment's link
#[test]
fn the_address_reads_back_as_the_comment() {
    let id: CommentId = C.parse().unwrap();
    let site: url::Url = "https://agora.example".parse().unwrap();
    let whole = site.join(&comment_href(POST.parse().unwrap(), id)).unwrap();
    assert_eq!(
        AgoraLink::parse_at(whole.as_str(), Some(&site)).unwrap(),
        AgoraLink::comment(id)
    );
}

#[tokio::test]
async fn a_tap_copies_and_shows_a_check_for_a_moment() {
    let fake = Fake::default();
    fake.answers.borrow_mut().push_back(Ok(()));
    let mut dom = dom(&fake);
    let idle = dioxus_ssr::render(&dom);
    click(&dom);
    // Asked during the click itself, before anything is polled
    assert_eq!(
        *fake.asked.borrow(),
        [format!("/agora/post/{POST}#comment-{C}")]
    );
    let html = settle(&mut dom).await;
    assert!(html.contains("copy-link copied"), "{html}");
    assert!(html.contains(">Link copied.<"), "{html}");
    fake.over.set(true);
    assert_eq!(settle(&mut dom).await, idle);
}

/// Refused, the reader is told and given the whole address; Close and a
/// copy that works both take it away
#[tokio::test]
async fn a_refused_copy_says_so_and_shows_the_address() {
    let fake = Fake::default();
    fake.answers
        .borrow_mut()
        .extend([refused(), Ok(()), refused()]);
    let mut dom = dom(&fake);
    click(&dom);
    let html = settle(&mut dom).await;
    assert_hydratable(&html);
    assert!(html.contains(r#"role="alert""#), "{html}");
    assert!(html.contains("let this page copy the link"), "{html}");
    let address = "https://agora.example/agora/post/p#comment-c";
    assert!(html.contains(&format!(r#"href="{address}""#)), "{html}");
    assert!(html.contains(&format!(">{address}<")), "{html}");
    assert!(!html.contains("copied"), "{html}");
    assert!(!html.contains("Link copied"), "{html}");
    click(&dom);
    let html = settle(&mut dom).await;
    assert!(html.contains("copy-link copied"), "{html}");
    assert!(!html.contains(r#"role="alert""#), "{html}");
    click(&dom);
    assert!(settle(&mut dom).await.contains(r#"role="alert""#));
    fire(&dom, "click", "Close");
    let html = settle(&mut dom).await;
    assert!(!html.contains(r#"role="alert""#), "{html}");
}

/// On a thread's page the post and every comment have one, a stub and a
/// removed comment included, each to its own place, and the page has one
/// status line
#[test]
fn a_thread_has_one_for_the_post_and_each_comment() {
    let mut read = fixtures::post_with_comments();
    let removed = CommentId::from(uuid::Uuid::from_u128(7));
    read.comments = vec![
        fixtures::comment(),
        crate::responses::CommentResponse {
            id: removed,
            agent_name: None,
            deleted_at: Some(fixtures::at()),
            ..fixtures::comment()
        },
    ];
    read.comment_stubs = vec![crate::responses::CommentStub {
        id: uuid::Uuid::from_u128(8).into(),
        ..fixtures::comment_stub()
    }];
    let post = read.post.id;
    let ids: Vec<CommentId> = read
        .comments
        .iter()
        .map(|c| c.id)
        .chain(read.comment_stubs.iter().map(|s| s.id))
        .collect();
    let html = pre_render(ThreadIsland, ThreadPage::loaded(read));
    assert_eq!(html.matches(r#"class="copy-link""#).count(), 4, "{html}");
    for id in ids {
        let href = comment_href(post, id);
        assert_eq!(
            html.matches(&format!(r#"href="{href}""#)).count(),
            1,
            "{html}"
        );
        assert!(html.contains(&format!(r#"id="comment-{id}""#)), "{html}");
    }
    assert!(
        html.contains(r#"aria-label="Copy link to this removed comment""#),
        "{html}"
    );
    assert_eq!(html.matches(r#"role="status""#).count(), 1, "{html}");
    assert_hydratable(&html);
}
