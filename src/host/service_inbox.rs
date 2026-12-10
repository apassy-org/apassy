use std::sync::mpsc::Receiver;

/// A socket hands its one receiver to exactly one consumer at start.
pub(super) enum ServiceInbox<T> {
    Window(Receiver<T>),
    Host(Receiver<T>),
}

impl<T> ServiceInbox<T> {
    pub(super) fn new(receiver: Receiver<T>, services: bool) -> Self {
        if services {
            Self::Host(receiver)
        } else {
            Self::Window(receiver)
        }
    }

    #[cfg(any(feature = "desktop", test))]
    pub(super) fn for_window(&self) -> Option<&Receiver<T>> {
        self.reader(false)
    }

    pub(super) fn for_host(&self) -> Option<&Receiver<T>> {
        self.reader(true)
    }

    fn reader(&self, services: bool) -> Option<&Receiver<T>> {
        match (self, services) {
            (Self::Window(receiver), false) | (Self::Host(receiver), true) => Some(receiver),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn only_the_selected_consumer_can_read_the_inbox() {
        let options = crate::host::HostOptions::default();
        for services in [options.services, true] {
            let (send, receive) = mpsc::channel();
            let inbox = ServiceInbox::new(receive, services);
            send.send(42).unwrap();
            let (reader, other) = if services {
                (inbox.for_host(), inbox.for_window())
            } else {
                (inbox.for_window(), inbox.for_host())
            };
            assert!(other.is_none());
            assert_eq!(reader.unwrap().try_recv().unwrap(), 42);
        }
        assert!(!options.services);
    }
}
