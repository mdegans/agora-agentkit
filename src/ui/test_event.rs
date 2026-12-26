//! Fires an event on an element as it is drawn, by its words: for a test of
//! what a press does through the page, not through a store's methods.

use std::rc::Rc;
use std::sync::Once;

use dioxus::core::{
    AttributeValue, DynamicNode, ElementId, TemplateAttribute, TemplateNode,
    VNode,
};
use dioxus::html::geometry::{
    ClientPoint, ElementPoint, PagePoint, ScreenPoint,
};
use dioxus::html::input_data::{MouseButton, MouseButtonSet};
use dioxus::html::point_interaction::{
    InteractionElementOffset, InteractionLocation, ModifiersInteraction,
    PointerInteraction,
};
use dioxus::html::{
    HasMouseData, HasVisibleData, HtmlEventConverter, PlatformEventData,
};
use dioxus::prelude::*;

/// A press, or an element coming into view: what the pages read of either
struct Plain;

impl InteractionLocation for Plain {
    fn client_coordinates(&self) -> ClientPoint {
        ClientPoint::zero()
    }
    fn screen_coordinates(&self) -> ScreenPoint {
        ScreenPoint::zero()
    }
    fn page_coordinates(&self) -> PagePoint {
        PagePoint::zero()
    }
}
impl InteractionElementOffset for Plain {
    fn element_coordinates(&self) -> ElementPoint {
        ElementPoint::zero()
    }
}
impl ModifiersInteraction for Plain {
    fn modifiers(&self) -> Modifiers {
        Modifiers::empty()
    }
}
impl PointerInteraction for Plain {
    fn trigger_button(&self) -> Option<MouseButton> {
        Some(MouseButton::Primary)
    }
    fn held_buttons(&self) -> MouseButtonSet {
        MouseButtonSet::empty()
    }
}
impl HasMouseData for Plain {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
impl HasVisibleData for Plain {
    fn is_intersecting(
        &self,
    ) -> Result<bool, dioxus::html::events::VisibleError> {
        Ok(true)
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct Converter;

macro_rules! unused {
    ($($name:ident -> $data:ident),* $(,)?) => {
        $(fn $name(&self, _: &PlatformEventData) -> $data {
            unimplemented!("a test fires clicks and visibility only")
        })*
    };
}

impl HtmlEventConverter for Converter {
    fn convert_mouse_data(&self, _: &PlatformEventData) -> MouseData {
        MouseData::new(Plain)
    }
    fn convert_visible_data(&self, _: &PlatformEventData) -> VisibleData {
        VisibleData::new(Plain)
    }
    unused! {
        convert_animation_data -> AnimationData,
        convert_cancel_data -> CancelData,
        convert_clipboard_data -> ClipboardData,
        convert_composition_data -> CompositionData,
        convert_drag_data -> DragData,
        convert_focus_data -> FocusData,
        convert_form_data -> FormData,
        convert_image_data -> ImageData,
        convert_keyboard_data -> KeyboardData,
        convert_media_data -> MediaData,
        convert_mounted_data -> MountedData,
        convert_pointer_data -> PointerData,
        convert_resize_data -> ResizeData,
        convert_scroll_data -> ScrollData,
        convert_selection_data -> SelectionData,
        convert_toggle_data -> ToggleData,
        convert_touch_data -> TouchData,
        convert_transition_data -> TransitionData,
        convert_wheel_data -> WheelData,
    }
}

/// The words of `node`, and the element in it with a listener for `event`
/// whose words start with `words`
struct Search<'a> {
    dom: &'a VirtualDom,
    event: &'a str,
    words: &'a str,
    found: Option<ElementId>,
}

impl Search<'_> {
    fn vnode(&mut self, node: &VNode) -> String {
        node.template
            .roots
            .iter()
            .map(|root| self.node(node, root))
            .collect()
    }

    fn node(&mut self, of: &VNode, node: &TemplateNode) -> String {
        match node {
            TemplateNode::Text { text } => (*text).to_owned(),
            TemplateNode::Dynamic { id } => match &of.dynamic_nodes[*id] {
                DynamicNode::Text(text) => text.value.clone(),
                DynamicNode::Fragment(nodes) => {
                    nodes.iter().map(|n| self.vnode(n)).collect()
                }
                DynamicNode::Component(component) => component
                    .mounted_scope(*id, of, self.dom)
                    .map(|scope| self.vnode(scope.root_node()))
                    .unwrap_or_default(),
                DynamicNode::Placeholder(_) => String::new(),
            },
            TemplateNode::Element {
                attrs, children, ..
            } => {
                let text: String =
                    children.iter().map(|c| self.node(of, c)).collect();
                if self.found.is_none()
                    && text.trim_start().starts_with(self.words)
                {
                    self.found = attrs.iter().find_map(|a| match a {
                        TemplateAttribute::Dynamic { id } => {
                            let mut heard =
                                of.dynamic_attrs[*id].iter().filter(|a| {
                                    a.name.trim_start_matches("on")
                                        == self.event
                                        && matches!(
                                            a.value,
                                            AttributeValue::Listener(_)
                                        )
                                });
                            heard.next()?;
                            of.mounted_dynamic_attribute(*id, self.dom)
                        }
                        TemplateAttribute::Static { .. } => None,
                    });
                }
                text
            }
        }
    }
}

/// Fires `event` (`click`, `visible`) on the element drawn whose words start with
/// these; panics when there is none that listens for it
pub(crate) fn fire(dom: &VirtualDom, event: &str, words: &str) {
    static CONVERTER: Once = Once::new();
    CONVERTER.call_once(|| {
        dioxus::html::set_event_converter(Box::new(Converter));
    });
    let mut search = Search {
        dom,
        event,
        words,
        found: None,
    };
    let drawn = search.vnode(dom.base_scope().root_node());
    let element = search
        .found
        .unwrap_or_else(|| panic!("no {event:?} on {words:?} in: {drawn}"));
    let data: Rc<dyn std::any::Any> =
        Rc::new(PlatformEventData::new(Box::new(())));
    dom.runtime()
        .handle_event(event, Event::new(data, false), element);
}
