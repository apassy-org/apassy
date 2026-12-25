/// Scene-owned receipts survive a card that leaves the list for a moment.
enum RequestsLocalReceipt: Equatable {
    case idle
    case sending
    case denied
    case failed(String)
}
