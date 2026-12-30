"""What App Review compares: the links of the iPhone app, the pages of the site, and the texts on the
deletion of an account. Source checks only: they build nothing and prove no published page."""

from pathlib import Path
import re
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "ios/ApassyCompanion/Sources"
PAGES = ROOT / "site/src/pages"
TEXTS = (APP / "Vault/VaultText.swift").read_text(encoding="utf-8")


def page(name: str) -> str:
    """A page of the site as one line, so a sentence is found across line breaks."""
    return " ".join((PAGES / f"{name}.astro").read_text(encoding="utf-8").split())


def swift_text(name: str) -> str:
    """The value of `static let <name> = "…"` in VaultText.swift."""
    match = re.search(rf'static let {name} =\s*"([^"]*)"', TEXTS)
    if match is None:
        raise AssertionError(f"no text {name} in VaultText.swift")
    return match.group(1)


class AppLinksTests(unittest.TestCase):
    def test_each_link_of_the_app_is_a_page_of_the_site(self):
        block = re.search(r"enum AppLinks \{(.*?)\n\}", TEXTS, re.S).group(1)
        links = dict(re.findall(r'static let (\w+) = URL\(string: "([^"]+)"\)!', block))
        self.assertEqual(set(links), {"privacyPolicy", "support"})
        for name, link in links.items():
            url = urlsplit(link)
            self.assertEqual((url.scheme, url.netloc, url.query, url.fragment), ("https", "apassy.wyderka.cc", "", ""))
            self.assertTrue((PAGES / f"{url.path.strip('/')}.astro").is_file(), f"{name}: no page {url.path}")

    def test_settings_shows_both_links(self):
        source = (APP / "Views/Settings/AdvancedSettingsView.swift").read_text(encoding="utf-8")
        self.assertIn('Link("Privacy Policy", destination: AppLinks.privacyPolicy)', source)
        self.assertIn('Link("Support", destination: AppLinks.support)', source)


class SupportPageTests(unittest.TestCase):
    def test_a_draft_says_so_and_nothing_links_it(self):
        source = page("support")
        draft = re.search(r"const DRAFT = (true|false);", source).group(1) == "true"
        layout = (ROOT / "site/src/layouts/Page.astro").read_text(encoding="utf-8")
        self.assertIn("noindex={DRAFT}", source)
        self.assertIn("{DRAFT && <p class=\"draft\"", source)
        self.assertEqual('href="/support"' in layout, not draft, "the footer links the page only when it is published")

    def test_the_contact_comes_from_the_facts_of_the_owner(self):
        source = page("support")
        self.assertIn("LEGAL.email", source)
        self.assertNotRegex(source, r"[\w.]+@[\w-]+\.\w+", "no address of its own")


class SellerTests(unittest.TestCase):
    def test_no_page_guesses_the_seller(self):
        """The seller of the App Store app is open: only lib/legal.ts names an entity."""
        for name in ("privacy", "privacy-connect", "support"):
            for entity in ("Wyderka Labs", "Productmesh", "Apprife"):
                self.assertNotIn(entity, page(name), name)


class PrivacyPolicyTests(unittest.TestCase):
    def test_the_sentences_that_were_wrong_are_gone(self):
        policy = page("privacy")
        for old in (
            "Neither app has accounts",
            "It registers no push token",
            "your iPhone, and your Apple Watch. Apassy needs no account",
            "iCloud Drive, the Apassy relay, or neither",
        ):
            self.assertNotIn(old, policy)
        self.assertNotIn("What changes in the privacy policy", page("privacy-connect"))

    def test_the_policy_names_the_push_gateway_and_its_limits(self):
        policy = page("privacy")
        contract = (ROOT / "docs/contracts/push-gateway-v1.md").read_text(encoding="utf-8")
        self.assertIn("our push gateway", policy)
        self.assertIn("180 days", policy)
        self.assertIn("(180 days)", contract)
        self.assertIn("at most one day", policy)
        self.assertIn("Turning them off only in iOS Settings", policy)

    def test_the_policy_and_the_core_agree_on_the_text_of_a_notification(self):
        """No Mac sends a sealed summary yet. When one does, this text and the App Privacy answers change."""
        marks = ("x-apassy-push-summary", "summary_header", "apassy-push-summary-v1")
        self.assertIn('"A question is waiting". The notification has no other content', page("privacy"))
        senders = [
            path.relative_to(ROOT).as_posix()
            for folder in ("src", "mac", "crates/apassy-mac-core", "crates/apassy-app")
            for path in (ROOT / folder).rglob("*")
            if path.suffix in {".rs", ".swift"} and any(mark in path.read_text(encoding="utf-8").lower() for mark in marks)
        ]
        self.assertEqual(senders, [])


class AccountDeletionTests(unittest.TestCase):
    def test_forget_never_claims_to_delete_the_account(self):
        self.assertIn("does not delete the account", swift_text("confirmOnAccount"))
        stays = swift_text("accountStaysLine")
        self.assertIn("does not delete the account", stays)
        self.assertIn("on your Mac, in Settings > Apassy Connect", stays)
        for name in ("privacy-connect", "support"):
            self.assertRegex(page(name), r'"Forget This iPhone…"[^.]*does not delete the account\.')

    def test_the_named_control_exists_on_the_mac(self):
        account = (ROOT / "mac/Apassy/Connect/ConnectRoot.swift").read_text(encoding="utf-8")
        settings = (ROOT / "mac/Apassy/Settings/SettingsRoot.swift").read_text(encoding="utf-8")
        self.assertIn('Button("Delete Account…", role: .destructive)', account)
        self.assertIn('self == .connect ? "Apassy Connect" : title', settings)


if __name__ == "__main__":
    unittest.main()
