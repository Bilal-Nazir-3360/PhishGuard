"""Embedded training datasets used when no external CSV is provided.

The goal is to provide a self-contained project that trains out of the box.
These samples are synthetic / publicly known phishing patterns and are large
enough to learn useful separations. For production use, drop CSV files into
the `data/` folder (see `data_loader.py`) and the trainer will prefer them.
"""

from __future__ import annotations

from typing import List, Tuple


SAMPLE_PHISHING_URLS: List[str] = [
    "http://secure-paypal.com.verify-login.ru/account/update",
    "http://paypa1-login.com/signin",
    "http://appleid.apple.com.verify-account.help/login",
    "http://bankofamerica.com.secure-login.ru/auth",
    "http://login-microsoft365.com/authenticate/confirm",
    "http://amaz0n-security-alert.com/update",
    "http://chase-onlinebanking.verify-now.tk/login",
    "http://facebook-security-check.xyz/reset-password",
    "http://192.168.10.14/login.php?user=admin",
    "http://dropbox-sharedfile.secure-access.pw/view",
    "http://netflix-billing-update.info/pay",
    "http://wellsfargo.com.support-center.help/verify",
    "http://irs-tax-refund-portal.com/claim?id=8823",
    "http://bit.ly/2fakeLink",
    "http://tinyurl.com/free-gift-iphone",
    "http://login.office365.securelogin.gq/auth?url=verify",
    "http://ebay-customer-verify.com/signin",
    "http://appleid-locked.help/recover-account",
    "http://instagram-support-verify.ml/login",
    "http://steam-community-giftcard.ru/claim",
    "http://binance-wallet-verify.com/unlock",
    "http://google-docs-shared-file.click/open",
    "http://outlook-mail-secure-login.cf/auth",
    "http://amazonaws-security.invoice-pay.top/confirm",
    "http://linkedin-account-suspended.fyi/verify",
    "http://docusign-secure-doc.tk/signin",
    "http://whatsapp-backup-restore.ml/verify?code=882",
    "http://fedex-package-delivery-confirm.info/track",
    "http://dhl-shipment-update.xyz/pay-fee",
    "http://usps-redelivery-confirm.top/confirm",
    "http://microsoft-support-fix-virus.live/call",
    "http://icloud-findmyiphone-verify.ru/login",
    "http://secure-update-passwrd.co/reset",
    "http://t.co/suspicious-login",
    "http://spotify-premium-giftcode.cf/claim",
    "http://coinbase-wallet-verify-login.ru/auth",
    "http://onedrive-shared-documents.pw/file",
    "http://bank-of-america-online.verify-id.help/login",
    "http://att-customer-login-verify.info/account",
    "http://verizon-account-locked.live/unlock",
    "http://dropbox-account-recovery.cf/restore",
    "http://paypal.com-secure-login.update-account.top/",
    "http://facebook.com-login-checkpoint.help/recover",
    "http://apple-id-unlock-support.ga/verify",
    "http://google.security-alert-login.tk/reset",
    "http://crypto-airdrop-claim.gq/wallet",
    "http://metamask-wallet-verify.ml/unlock",
    "http://twitter-verify-badge.help/apply",
    "http://netflix-com-renew-plan.pw/payment",
    "http://hsbc-online-verification.ru/login",
]


SAMPLE_LEGIT_URLS: List[str] = [
    "https://www.google.com/search?q=machine+learning",
    "https://www.wikipedia.org/wiki/Phishing",
    "https://github.com/scikit-learn/scikit-learn",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.microsoft.com/en-us/windows",
    "https://www.apple.com/iphone/",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.nytimes.com/section/technology",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://fastapi.tiangolo.com/tutorial/first-steps/",
    "https://reactjs.org/docs/hooks-intro.html",
    "https://tailwindcss.com/docs/installation",
    "https://nodejs.org/en/docs/",
    "https://www.mongodb.com/docs/manual/",
    "https://kaggle.com/datasets",
    "https://www.linkedin.com/in/someone",
    "https://news.ycombinator.com/",
    "https://www.bbc.com/news/technology",
    "https://www.coursera.org/learn/machine-learning",
    "https://www.khanacademy.org/math/calculus-1",
    "https://www.reddit.com/r/MachineLearning",
    "https://openai.com/research",
    "https://ai.googleblog.com/",
    "https://research.facebook.com/",
    "https://aws.amazon.com/ec2/",
    "https://cloud.google.com/compute",
    "https://azure.microsoft.com/en-us/services/",
    "https://www.djangoproject.com/",
    "https://flask.palletsprojects.com/en/3.0.x/",
    "https://vuejs.org/guide/introduction.html",
    "https://angular.io/docs",
    "https://expressjs.com/en/starter/installing.html",
    "https://spring.io/projects/spring-boot",
    "https://kotlinlang.org/docs/home.html",
    "https://www.rust-lang.org/learn",
    "https://go.dev/doc/",
    "https://www.oracle.com/java/",
    "https://www.ibm.com/cloud",
    "https://www.sap.com/index.html",
    "https://www.salesforce.com/products/",
    "https://zoom.us/meetings",
    "https://slack.com/help",
    "https://www.dropbox.com/home",
    "https://www.netflix.com/browse",
    "https://www.spotify.com/us/",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.twitch.tv/directory",
    "https://www.paypal.com/us/home",
    "https://www.bankofamerica.com/",
    "https://www.chase.com/personal",
]


SAMPLE_PHISHING_EMAILS: List[str] = [
    "Dear Customer, your PayPal account has been limited. Click here immediately to verify your identity and avoid suspension. Enter your password and credit card details to restore access.",
    "URGENT: Your Apple ID was used to sign in on a new device. If this was not you, verify your account now by clicking the link below. Failure to respond in 24 hours will lock your account permanently.",
    "Congratulations! You have been selected as the winner of a $1000 Amazon gift card. Click here to claim your prize before it expires. Provide your bank details to receive the reward.",
    "Your Netflix membership is on hold because we were unable to validate your billing information. Please update your payment details immediately to continue watching.",
    "Dear user, unusual activity was detected on your Microsoft 365 account. Sign in now to verify your credentials and secure your mailbox.",
    "IRS Notification: You are eligible for a tax refund of $892.20. To receive your refund, submit the verification form with your social security number and bank account.",
    "Your package could not be delivered. Please confirm the address and pay a small redelivery fee of $2.99 by clicking the link below.",
    "Security Alert: Someone tried to access your bank account from an unknown IP. Reset your password immediately by following the link provided.",
    "Final notice: your domain name will be deactivated in 24 hours. Renew immediately by submitting payment through the secure portal.",
    "Hello, this is your HR department. Please review the attached salary revision document and log in with your company credentials to confirm.",
    "You have a new encrypted voicemail. Click here to listen. Sign in using your email password to decrypt the message.",
    "Dear Employee, your Office 365 mailbox is full. Verify and increase your quota by logging in at the provided link.",
    "Important: Your cryptocurrency wallet has been temporarily suspended. Verify ownership immediately or funds will be transferred to compliance.",
    "Dear Customer, your bank card has been blocked. Please confirm your identity by entering your PIN and CVV on the secure page.",
    "Attention: A shared document has been sent to you via DocuSign. Click the button to sign in and view the confidential file.",
    "Warning: your email password will expire today. Keep the same password by clicking KEEP PASSWORD and re-authenticating.",
    "We detected multiple failed login attempts on your account. Please click below to authenticate and restore access now.",
    "Reminder: Your invoice #4421 is overdue. Pay now to avoid legal action. Click to view the invoice and make payment.",
    "Your FedEx shipment is waiting for pickup. Pay the small customs fee of $1.99 and confirm your address to receive it.",
    "Action required: Please verify your LinkedIn profile. Your account will be suspended in 48 hours if not verified.",
    "Dear user, you have 5 pending messages in quarantine. Release them now by signing in with your email and password.",
    "Your Chase Online Banking account will be locked. Login immediately to prevent disruption of your online services.",
    "You have won a brand new iPhone 15 Pro! Click here to claim. Only the first 100 users will receive the reward.",
    "We could not process your last payment. Please update your credit card information to keep your subscription active.",
    "Hello, I am Mr. John from a Nigerian bank and I need your help to transfer $4,500,000. You will receive 30% for your assistance.",
]


SAMPLE_LEGIT_EMAILS: List[str] = [
    "Hi team, please find attached the meeting notes from yesterday's design review. Let me know if you have any comments before we share with leadership.",
    "Hello, thanks for registering for our webinar. The event starts on Thursday at 10 AM PST. You can add it to your calendar using the link in your dashboard.",
    "Dear professor, I wanted to follow up on the homework submission for week 6. I have attached my report and the accompanying code. Looking forward to your feedback.",
    "Hey, I picked up groceries on the way home. Do you want me to also grab something for dinner or should we order in tonight?",
    "Monthly newsletter: this month we cover the release of our new dashboard, product roadmap highlights, and an interview with our CTO about engineering culture.",
    "Your order #A1194 has shipped and is expected to arrive on Tuesday. You can track the package from your account order history page.",
    "Hi Sarah, the design mockups for the onboarding flow are ready for review. I left notes on the second screen about the microcopy.",
    "Thanks for attending the conference. Here is the recording of the keynote talk and the slide deck for further reference.",
    "Reminder: your dental appointment is scheduled for Friday at 3 PM. Reply STOP to unsubscribe from reminders.",
    "Dear candidate, we were impressed with your application and would like to invite you for a technical interview next week.",
    "Hi all, I'm going on vacation next week. Please reach out to my colleague Mark for anything urgent during that time.",
    "The quarterly financial report is now available on the internal wiki. Please review before our team meeting on Monday.",
    "Happy birthday! Hope you have a great day. Let's grab lunch when you're back in the office next week.",
    "Hi, we have updated our privacy policy to reflect changes in data retention. No action is required from your side.",
    "Your library book 'Clean Code' is due in 3 days. Please return it to any branch or renew online through your account.",
    "Good morning, the power outage in building B has been resolved. All services are restored and functioning normally.",
    "Thanks for joining the open source community. Here is a list of good-first-issue tasks to help you get started.",
    "Hi team, attached is the sprint retrospective summary. Key action items are listed at the bottom.",
    "Our gym will be closed on Saturday for routine maintenance. Regular hours resume on Sunday morning.",
    "Hello, your travel itinerary for the San Francisco trip next month is confirmed. Hotel and flight details are attached.",
    "Hi Alex, I enjoyed our chat earlier. I am sharing the research paper on transformer architectures we discussed.",
    "The company picnic is scheduled for next Saturday at Central Park. Please RSVP so we can arrange catering.",
    "New employee handbook is available on the intranet. Please take 10 minutes to review it at your convenience.",
    "Hi, I just pushed a new branch with the refactored database module. Could you take a look whenever you get a chance?",
    "Reminder to submit your timesheet by end of day Friday so payroll can be processed on time.",
]


def load_url_dataset() -> Tuple[List[str], List[int]]:
    urls = SAMPLE_PHISHING_URLS + SAMPLE_LEGIT_URLS
    labels = [1] * len(SAMPLE_PHISHING_URLS) + [0] * len(SAMPLE_LEGIT_URLS)
    return urls, labels


def load_email_dataset() -> Tuple[List[str], List[int]]:
    emails = SAMPLE_PHISHING_EMAILS + SAMPLE_LEGIT_EMAILS
    labels = [1] * len(SAMPLE_PHISHING_EMAILS) + [0] * len(SAMPLE_LEGIT_EMAILS)
    return emails, labels
