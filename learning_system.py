
# learning_system.py
# PhishGuard - 30 Learning Modules and Individual Quizzes

import random


# ============================================================
# 30 LEARNING MODULES
# ============================================================

LESSONS = [
    {
        "id": 1,
        "title": "Introduction to Phishing",
        "category": "Phishing Fundamentals",
        "definition": "Phishing is a cyberattack in which criminals pretend to be trusted people or organizations to trick users into revealing sensitive information or performing unsafe actions.",
        "explanation": "Phishing commonly happens through emails, text messages, phone calls, and fake websites. Attackers create messages that appear genuine and use urgency, fear, or attractive offers to influence the victim. Their objective may be to steal passwords, banking information, or personal data.",
        "example": "You receive an email claiming to be from your bank. It says your account will be blocked unless you verify your details through a link. The link opens a fake banking page designed to collect your login information.",
        "warning_signs": [
            "Unexpected messages asking for personal or financial information.",
            "Urgent threats such as account suspension.",
            "Links that lead to unfamiliar websites.",
            "Unexpected attachments or suspicious offers."
        ],
        "prevention": [
            "Check the sender before trusting a message.",
            "Visit official websites directly instead of clicking unexpected links.",
            "Never share passwords, PINs, or OTPs through messages.",
            "Report suspicious messages to the relevant organization."
        ],
        "takeaway": "Always verify a message independently before sharing information or clicking its links."
    },
    {
        "id": 2,
        "title": "Recognizing Suspicious Emails",
        "category": "Email Security",
        "definition": "A suspicious email is a message containing unusual sender details, unexpected requests, misleading links, questionable attachments, or other signs that it may be fraudulent.",
        "explanation": "Fraudulent emails often imitate banks, educational institutions, delivery companies, employers, and online services. Attackers may copy logos and formatting to appear legitimate. A professional-looking email is not automatically trustworthy.",
        "example": "A student receives an email claiming to be from their college administration. It requests an immediate password update through an unfamiliar website. The sender's email address does not match the college's official domain.",
        "warning_signs": [
            "Sender address differs from the organization's official domain.",
            "Unexpected requests for passwords or OTPs.",
            "Unusual grammar, spelling, or formatting.",
            "Unexpected attachments or pressure to act quickly."
        ],
        "prevention": [
            "Inspect the complete sender email address.",
            "Confirm unusual requests through an official contact channel.",
            "Avoid opening unexpected attachments.",
            "Do not reply with confidential information."
        ],
        "takeaway": "Check the sender, message context, links, and attachments before trusting an email."
    },
    {
        "id": 3,
        "title": "Identifying Suspicious URLs",
        "category": "URL Security",
        "definition": "A URL is the address of a resource on the internet. A suspicious URL is a web address that may lead to a fraudulent, harmful, or misleading website.",
        "explanation": "Attackers often create addresses that resemble genuine websites. They may use misspelled brand names, extra words, misleading subdomains, or unfamiliar domain extensions. The visible link text may also differ from the actual destination.",
        "example": "A message displays the words 'Official Student Portal' but the actual link points to an unrelated domain. The page asks students to enter their college login details.",
        "warning_signs": [
            "Misspelled versions of familiar domain names.",
            "Unfamiliar domains in unexpected messages.",
            "URLs containing strange or unnecessary words.",
            "Links whose actual destination differs from displayed text."
        ],
        "prevention": [
            "Read the domain name carefully before visiting a website.",
            "Use bookmarks or type official addresses yourself.",
            "Avoid links received from unknown senders.",
            "Use a trusted URL analysis tool when unsure."
        ],
        "takeaway": "The actual domain matters more than the words displayed beside a link."
    },
    {
        "id": 4,
        "title": "Password and Account Safety",
        "category": "Account Security",
        "definition": "Password and account safety means protecting login credentials and account access from unauthorized people.",
        "explanation": "Passwords are often the first protection for online accounts. Reusing passwords creates risk because a password exposed on one service may be tried on another. Account security also depends on recovery settings, authentication methods, and monitoring.",
        "example": "A person uses the same password for their email and shopping account. If the shopping service experiences a data breach, the exposed password could put their email account at risk too.",
        "warning_signs": [
            "Login notifications from unfamiliar devices.",
            "Unexpected password reset messages.",
            "Account settings changed without your permission.",
            "The same password is reused across multiple services."
        ],
        "prevention": [
            "Use a unique password for every important account.",
            "Use a reputable password manager.",
            "Enable multi-factor authentication.",
            "Review account activity and recovery information."
        ],
        "takeaway": "Protect every important account with unique credentials and additional authentication."
    },
    {
        "id": 5,
        "title": "Reporting Phishing Attempts",
        "category": "Incident Awareness",
        "definition": "Reporting phishing means notifying the appropriate organization or security team about a suspicious message, link, website, or attempted scam.",
        "explanation": "Reporting helps security teams investigate suspicious activity and warn other people. If a message appears to imitate a bank, college, or online service, use that organization's official reporting channel. Do not forward suspicious attachments unnecessarily.",
        "example": "An employee receives a fake email claiming to be from the finance department. Instead of replying, the employee reports it to the organization's IT security team.",
        "warning_signs": [
            "A message requests confidential information unexpectedly.",
            "A sender impersonates a known person or organization.",
            "A link leads to a suspicious login page.",
            "A message contains an unexpected attachment."
        ],
        "prevention": [
            "Use the email provider's phishing-report feature.",
            "Notify your organization's IT or security team.",
            "Keep the original message available if the security team requests it.",
            "Warn affected people through verified communication channels."
        ],
        "takeaway": "Report suspicious activity through official channels instead of interacting with the sender."
    },
    {
        "id": 6,
        "title": "Introduction to Cybersecurity",
        "category": "Cybersecurity Fundamentals",
        "definition": "Cybersecurity is the practice of protecting computers, networks, applications, and data from unauthorized access, misuse, damage, and disruption.",
        "explanation": "Cybersecurity includes several areas, such as network security, application security, data protection, identity management, and incident response. A common foundation is the CIA triad: confidentiality, integrity, and availability.",
        "example": "A college protects student records using access permissions, secure authentication, backups, and network monitoring.",
        "warning_signs": [
            "Unexpected access to an account or system.",
            "Unusual changes to stored information.",
            "Services becoming unavailable unexpectedly.",
            "Security alerts or unfamiliar login activity."
        ],
        "prevention": [
            "Keep systems and applications updated.",
            "Use access controls and strong authentication.",
            "Maintain secure backups.",
            "Train users to recognize cyber threats."
        ],
        "takeaway": "Cybersecurity protects confidentiality, integrity, and availability of information."
    },
    {
        "id": 7,
        "title": "Types of Phishing Attacks",
        "category": "Phishing Fundamentals",
        "definition": "Phishing attacks are fraudulent attempts to obtain information or influence users by pretending to be trustworthy. Different types use different communication channels or targeting methods.",
        "explanation": "Common types include email phishing, spear phishing, whaling, smishing, and vishing. Email phishing targets people through email. Spear phishing is customized for a particular person or group. Whaling targets senior or high-value individuals. Smishing uses SMS, while vishing uses voice calls.",
        "example": "A person receives a text message pretending to be from a delivery company and asking them to open a payment link. This is an example of smishing.",
        "warning_signs": [
            "Unexpected requests through email, SMS, or phone calls.",
            "Messages customized using personal or workplace details.",
            "Callers claiming to represent trusted organizations.",
            "Requests for confidential information or urgent payments."
        ],
        "prevention": [
            "Verify requests using official contact details.",
            "Avoid opening unexpected links in messages.",
            "Do not disclose confidential information during unsolicited calls.",
            "Learn the differences between common phishing types."
        ],
        "takeaway": "Phishing can happen through multiple channels, not only email."
    },
    {
        "id": 8,
        "title": "How Phishing Attacks Work",
        "category": "Phishing Fundamentals",
        "definition": "A phishing attack is a deceptive process in which an attacker impersonates a trusted source to persuade a victim to reveal information or take an unsafe action.",
        "explanation": "A typical phishing incident begins with a deceptive message. The victim may be directed to a fake website, asked to open an attachment, or persuaded to share information. The attacker may then misuse the information or attempt unauthorized account access.",
        "example": "A user receives a fake account-security notification, visits a fraudulent page, and enters login details. The attacker may then attempt to access the real account.",
        "warning_signs": [
            "Unexpected security warnings.",
            "Links to unfamiliar sign-in pages.",
            "Requests to download unknown files.",
            "Pressure to act before verifying the request."
        ],
        "prevention": [
            "Pause and verify unexpected requests.",
            "Use official websites and applications.",
            "Keep endpoint protection and software updated.",
            "Enable multi-factor authentication."
        ],
        "takeaway": "Recognizing deception early can prevent a phishing attempt from becoming an account compromise."
    },
    {
        "id": 9,
        "title": "Social Engineering",
        "category": "Human-Centered Security",
        "definition": "Social engineering is the manipulation of people into revealing information, granting access, or performing actions that may compromise security.",
        "explanation": "Social engineering exploits human trust and emotions rather than relying only on technical weaknesses. Common tactics include impersonation, urgency, authority, fear, curiosity, and attractive offers.",
        "example": "Someone calls an employee pretending to be from technical support and asks for the employee's password to solve a made-up computer problem.",
        "warning_signs": [
            "Someone creates pressure to act immediately.",
            "A caller claims authority but cannot be verified.",
            "A request bypasses normal approval procedures.",
            "Someone asks for confidential information unexpectedly."
        ],
        "prevention": [
            "Verify identities through known contact details.",
            "Follow established approval procedures.",
            "Never share passwords or authentication codes.",
            "Report suspicious requests."
        ],
        "takeaway": "Trust should be verified, especially when a request involves access or confidential information."
    },
    {
        "id": 10,
        "title": "Email Security Fundamentals",
        "category": "Email Security",
        "definition": "Email security refers to the practices and technologies used to protect email accounts, messages, and attachments from unauthorized access, fraud, and malicious content.",
        "explanation": "Email security uses authentication, spam filtering, encryption, access controls, and user awareness. Technologies such as SPF, DKIM, and DMARC help receiving systems evaluate whether email is authorized and whether certain message details are trustworthy.",
        "example": "A company configures email authentication records and spam filtering to reduce fraudulent messages pretending to come from its domain.",
        "warning_signs": [
            "Unexpected messages from unfamiliar senders.",
            "Attachments unrelated to the message.",
            "Requests for sensitive information.",
            "Messages that fail normal organizational checks."
        ],
        "prevention": [
            "Use multi-factor authentication for email accounts.",
            "Enable available spam and phishing protection.",
            "Keep email applications updated.",
            "Learn to inspect sender details and attachments."
        ],
        "takeaway": "Email security combines technical controls with careful user behavior."
    },
    {
        "id": 11,
        "title": "Email Spoofing",
        "category": "Email Security",
        "definition": "Email spoofing is the practice of making an email appear to come from an address or organization that did not actually send it.",
        "explanation": "Email sender information can be misleading. Attackers may imitate a manager, bank, college, or service provider. Email authentication standards help receiving systems identify some unauthorized messages, but users should still verify unusual requests.",
        "example": "An employee receives an email that appears to come from the manager asking for confidential documents. The employee verifies the request with the manager through a known contact method.",
        "warning_signs": [
            "The sender's address does not match the claimed organization.",
            "A familiar display name uses an unfamiliar address.",
            "Unexpected requests for money or confidential files.",
            "Unusual reply-to information."
        ],
        "prevention": [
            "Inspect the full sender and reply-to addresses.",
            "Verify unusual requests independently.",
            "Organizations should configure SPF, DKIM, and DMARC.",
            "Report suspected impersonation."
        ],
        "takeaway": "A familiar display name does not prove that an email is genuine."
    },
    {
        "id": 12,
        "title": "Malicious Email Attachments",
        "category": "Email Security",
        "definition": "A malicious email attachment is a file delivered through email that may contain harmful content or attempt to compromise a device or application.",
        "explanation": "Attachments can be disguised as invoices, reports, forms, or delivery documents. Some files exploit software weaknesses or trick users into enabling unsafe features. Unexpected attachments should be treated cautiously, even when the sender appears familiar.",
        "example": "A person receives an unexpected invoice attachment from an unknown sender. The person verifies the invoice with the supposed company instead of opening the file.",
        "warning_signs": [
            "Unexpected files from unknown senders.",
            "Attachments unrelated to an ongoing conversation.",
            "Messages pressuring users to open a file immediately.",
            "Files requesting unusual permissions or actions."
        ],
        "prevention": [
            "Confirm unexpected attachments with the sender.",
            "Use updated security software.",
            "Keep document viewers and operating systems updated.",
            "Follow organizational attachment-handling policies."
        ],
        "takeaway": "Do not open unexpected attachments just because an email looks professional."
    },
    {
        "id": 13,
        "title": "Safe Email Practices",
        "category": "Email Security",
        "definition": "Safe email practices are habits that reduce the risk of fraud, information exposure, and account compromise when sending or receiving email.",
        "explanation": "Good email habits include checking recipients, verifying requests, protecting attachments, avoiding unnecessary sharing of confidential information, and reporting suspicious messages. Email accounts should also be protected with strong authentication.",
        "example": "Before sending a document containing student information, a staff member checks the recipient address and confirms that the recipient is authorized to receive it.",
        "warning_signs": [
            "Unexpected requests to share confidential files.",
            "Unfamiliar recipients added to a conversation.",
            "Messages asking users to bypass normal procedures.",
            "Suspicious links or attachments."
        ],
        "prevention": [
            "Double-check recipients before sending sensitive information.",
            "Use approved file-sharing methods.",
            "Verify unusual requests through another channel.",
            "Report suspicious emails."
        ],
        "takeaway": "Careful sending and receiving habits reduce everyday email security risks."
    },
    {
        "id": 14,
        "title": "Understanding URLs and Domains",
        "category": "Web Security",
        "definition": "A URL identifies the location of a resource on the internet. A domain is the human-readable name used to identify a website or internet service.",
        "explanation": "A URL may contain a scheme, domain, path, query parameters, and fragment. The domain is especially important when checking whether a website belongs to the organization it claims to represent. Subdomains and domain endings should be interpreted carefully.",
        "example": "In `https://portal.example.com/login`, the scheme is HTTPS, the domain is `portal.example.com`, and the path is `/login`.",
        "warning_signs": [
            "A domain that imitates a known brand.",
            "Unexpected extra words in the domain.",
            "A domain unrelated to the claimed organization.",
            "Unusual redirects or misleading link text."
        ],
        "prevention": [
            "Learn to identify the registered domain.",
            "Use official bookmarks for frequently visited sites.",
            "Check unexpected redirects before entering information.",
            "Do not rely only on a website's logo or appearance."
        ],
        "takeaway": "Understanding URL structure helps users identify misleading web addresses."
    },
    {
        "id": 15,
        "title": "Fake Websites and Website Cloning",
        "category": "Web Security",
        "definition": "A fake website is a site designed to mislead visitors. Website cloning imitates the appearance or layout of a genuine website to make the fake site seem trustworthy.",
        "explanation": "Fraudulent websites may copy logos, colors, forms, and page layouts. Their purpose may be to collect login credentials, personal details, or payment information. A copied design does not establish that a website is official.",
        "example": "A fake shopping page copies the appearance of a popular store but uses a different domain and requests payment through an unusual method.",
        "warning_signs": [
            "The domain does not match the official brand domain.",
            "Contact details are missing or inconsistent.",
            "The site requests unnecessary sensitive information.",
            "Prices or offers appear unusually unrealistic."
        ],
        "prevention": [
            "Visit stores using their official website or application.",
            "Check domain details and contact information.",
            "Avoid entering payment details on unfamiliar sites.",
            "Use trusted payment methods and report fake sites."
        ],
        "takeaway": "A website can look genuine while being controlled by someone else."
    },
    {
        "id": 16,
        "title": "HTTPS, SSL and Digital Certificates",
        "category": "Web Security",
        "definition": "HTTPS is the secure version of HTTP that uses encryption through TLS. Digital certificates help authenticate a website's identity and support secure connections.",
        "explanation": "TLS helps protect data while it travels between a browser and a website. A valid HTTPS connection does not prove that a website is honest or safe; fraudulent websites can also use HTTPS.",
        "example": "A student uses an HTTPS college portal. The encrypted connection helps protect information in transit, but the student must still confirm that the domain is the official college domain.",
        "warning_signs": [
            "The domain differs from the official website.",
            "The browser displays a certificate or connection warning.",
            "A site requests sensitive details without a clear reason.",
            "A user assumes HTTPS alone proves legitimacy."
        ],
        "prevention": [
            "Use the correct official domain.",
            "Do not ignore browser certificate warnings.",
            "Keep browsers and operating systems updated.",
            "Remember that HTTPS does not guarantee a website is trustworthy."
        ],
        "takeaway": "HTTPS protects a connection, but users must still verify the website itself."
    },
    {
        "id": 17,
        "title": "Safe Browsing Practices",
        "category": "Web Security",
        "definition": "Safe browsing means using the internet in ways that reduce exposure to fraudulent websites, malicious downloads, privacy risks, and unauthorized access.",
        "explanation": "Safe browsing includes checking website addresses, avoiding untrusted downloads, reviewing permissions, keeping browsers updated, and being careful with public devices and networks.",
        "example": "A student avoids downloading an unknown application from a pop-up advertisement and instead uses the software developer's official website.",
        "warning_signs": [
            "Unexpected pop-ups claiming the device is infected.",
            "Downloads from unfamiliar websites.",
            "Websites requesting unnecessary permissions.",
            "Repeated redirects to unrelated pages."
        ],
        "prevention": [
            "Keep browsers and extensions updated.",
            "Download software from trusted sources.",
            "Review website permissions.",
            "Avoid entering sensitive information on untrusted websites."
        ],
        "takeaway": "Browse carefully and use trusted sources for websites, downloads, and services."
    },
    {
        "id": 18,
        "title": "Password Security",
        "category": "Account Security",
        "definition": "Password security is the practice of creating, storing, and protecting passwords so that unauthorized people cannot easily access accounts.",
        "explanation": "Password security depends on uniqueness, sufficient length, secure storage, and protection against disclosure. Reusing passwords increases the impact of a data breach, while sharing passwords makes access harder to control.",
        "example": "A user creates a different password for email, banking, and social media instead of using one password everywhere.",
        "warning_signs": [
            "The same password is used on many websites.",
            "Passwords are shared through messages.",
            "Passwords are stored in unprotected notes.",
            "Unexpected login alerts appear."
        ],
        "prevention": [
            "Use long, unique passwords.",
            "Use a reputable password manager.",
            "Enable multi-factor authentication.",
            "Change compromised passwords and review account activity."
        ],
        "takeaway": "Unique passwords reduce the chance that one exposed password compromises multiple accounts."
    },
    {
        "id": 19,
        "title": "Strong Passwords and Password Managers",
        "category": "Account Security",
        "definition": "A strong password is difficult to guess and is unique to an account. A password manager is a tool that securely stores and helps manage passwords.",
        "explanation": "Long passwords or passphrases are generally harder to guess than short, predictable passwords. Password managers can generate and store unique credentials, reducing the temptation to reuse passwords.",
        "example": "A student uses a password manager to create a different long password for each online service and protects the manager with a strong master password.",
        "warning_signs": [
            "Passwords contain predictable personal information.",
            "The same password is reused.",
            "Passwords are written where others can access them.",
            "A password manager is installed from an untrusted source."
        ],
        "prevention": [
            "Create long, unique passwords or passphrases.",
            "Choose a reputable password manager.",
            "Protect the password manager account with MFA.",
            "Never share the master password."
        ],
        "takeaway": "A password manager makes it easier to maintain unique passwords for different accounts."
    },
    {
        "id": 20,
        "title": "Two-Factor and Multi-Factor Authentication",
        "category": "Account Security",
        "definition": "Two-factor authentication (2FA) requires two different types of proof to verify identity. Multi-factor authentication (MFA) uses two or more authentication factors.",
        "explanation": "Authentication factors commonly include something you know, something you have, and something you are. A password plus an authenticator-app approval is an example of two-factor authentication.",
        "example": "After entering a password, a user must approve a sign-in request in an authenticator application before accessing the account.",
        "warning_signs": [
            "Unexpected authentication approval requests.",
            "Repeated verification prompts the user did not initiate.",
            "Requests to share authentication codes.",
            "Account recovery details changed unexpectedly."
        ],
        "prevention": [
            "Enable MFA on important accounts.",
            "Prefer phishing-resistant methods when available.",
            "Never approve sign-ins you did not initiate.",
            "Keep recovery methods secure and up to date."
        ],
        "takeaway": "MFA adds another layer of protection beyond a password."
    },
    {
        "id": 21,
        "title": "OTP Scams and Account Takeover",
        "category": "Account Security",
        "definition": "An OTP is a one-time password used for temporary verification. An OTP scam occurs when someone tricks a user into sharing a code. Account takeover happens when an unauthorized person gains control of an account.",
        "explanation": "Scammers may pretend to be customer support, bank staff, or delivery agents and ask for a verification code. A genuine service should not need a user to disclose an OTP to an unsolicited caller or message.",
        "example": "A caller claims to be from a bank and asks a customer to read out an OTP. The customer refuses and contacts the bank through its official number.",
        "warning_signs": [
            "Someone asks you to disclose an OTP.",
            "Unexpected login or transaction verification messages arrive.",
            "You receive password-reset alerts you did not request.",
            "Account recovery details change unexpectedly."
        ],
        "prevention": [
            "Never disclose OTPs to callers or message senders.",
            "Do not approve unfamiliar login requests.",
            "Contact the service through official channels.",
            "Secure the account immediately if access appears compromised."
        ],
        "takeaway": "An OTP is confidential verification information and should not be shared with another person."
    },
    {
        "id": 22,
        "title": "Social Media Account Security",
        "category": "Privacy and Accounts",
        "definition": "Social media account security means protecting social networking accounts and the personal information shared through them.",
        "explanation": "Social media accounts may contain private conversations, photographs, contacts, and personal details. Attackers may impersonate users, send fraudulent links, or misuse exposed information.",
        "example": "A user receives a message from an account pretending to be a friend. The message requests login details to vote in an online contest. The user verifies the request with the friend through another channel.",
        "warning_signs": [
            "Unexpected messages asking for login details.",
            "Unknown login notifications.",
            "Posts or messages you did not create.",
            "Unfamiliar applications connected to the account."
        ],
        "prevention": [
            "Use unique passwords and MFA.",
            "Review privacy settings and connected applications.",
            "Avoid sharing sensitive personal details publicly.",
            "Report impersonation and suspicious messages."
        ],
        "takeaway": "Protect social accounts by securing access and limiting unnecessary personal information."
    },
    {
        "id": 23,
        "title": "Introduction to Malware",
        "category": "Malware Awareness",
        "definition": "Malware is software intentionally created to disrupt systems, steal information, spy on users, or perform other unauthorized actions.",
        "explanation": "Common malware categories include viruses, worms, trojans, ransomware, spyware, and adware. Malware may reach devices through unsafe downloads, compromised websites, or malicious attachments.",
        "example": "A user downloads an application from an untrusted website. The application contains unwanted software that compromises the device.",
        "warning_signs": [
            "Unexpected security alerts.",
            "Unfamiliar applications or browser extensions.",
            "Unusual device behavior after an unknown download.",
            "Unexpected changes to files or system settings."
        ],
        "prevention": [
            "Download applications from trusted sources.",
            "Keep operating systems and software updated.",
            "Use reputable security protection.",
            "Avoid unexpected attachments and downloads."
        ],
        "takeaway": "Malware takes many forms, so trusted downloads and updated systems are important."
    },
    {
        "id": 24,
        "title": "Ransomware Awareness",
        "category": "Malware Awareness",
        "definition": "Ransomware is a type of malware that can deny access to data or systems and demand payment in exchange for restoring access.",
        "explanation": "Ransomware incidents can disrupt individuals, businesses, schools, and public services. Prevention includes backups, software updates, access controls, and user awareness. Paying a demand does not guarantee data recovery.",
        "example": "A small business discovers that important files are inaccessible after a malware incident. The business follows its incident-response plan and contacts its security team.",
        "warning_signs": [
            "Unexpected inability to access important files.",
            "Security tools report suspicious activity.",
            "Unusual system behavior after an unknown download.",
            "Unexpected changes to files or system availability."
        ],
        "prevention": [
            "Maintain tested backups.",
            "Keep systems and applications updated.",
            "Use least-privilege access controls.",
            "Train users to recognize suspicious attachments and links."
        ],
        "takeaway": "Backups, updates, access controls, and incident planning help reduce ransomware impact."
    },
    {
        "id": 25,
        "title": "Spyware and Keylogger Awareness",
        "category": "Malware Awareness",
        "definition": "Spyware is software that secretly collects information about a user or device. A keylogger is a tool that records keyboard input and may be used for unauthorized monitoring.",
        "explanation": "Spyware and keyloggers can threaten privacy and account security. They may be installed through untrusted applications, deceptive downloads, or compromised devices. Only authorized monitoring should be used, with clear consent and proper controls.",
        "example": "A device begins showing unusual behavior after an untrusted application was installed. The user runs a trusted security check and reviews installed applications.",
        "warning_signs": [
            "Unfamiliar applications or extensions.",
            "Unexpected permission requests.",
            "Security alerts about unwanted software.",
            "Unusual account activity from a device."
        ],
        "prevention": [
            "Install software only from trusted sources.",
            "Review application permissions.",
            "Keep security software and operating systems updated.",
            "Remove unwanted applications using trusted procedures."
        ],
        "takeaway": "Protect privacy by controlling what software is installed and what permissions it receives."
    },
    {
        "id": 26,
        "title": "Wi-Fi and Network Security",
        "category": "Network Security",
        "definition": "Wi-Fi and network security involves protecting wireless and wired networks against unauthorized access, misuse, and data exposure.",
        "explanation": "Networks connect devices and allow information to move between them. Security measures include strong router settings, encryption, access control, software updates, and careful use of public networks.",
        "example": "A student avoids accessing sensitive accounts on an unfamiliar public Wi-Fi network and uses a trusted connection instead.",
        "warning_signs": [
            "Unknown devices connected to a private network.",
            "Unexpected router configuration changes.",
            "Unfamiliar Wi-Fi networks imitating known names.",
            "Network security warnings."
        ],
        "prevention": [
            "Use modern Wi-Fi encryption and a strong router password.",
            "Change default router administrator credentials.",
            "Keep router firmware updated.",
            "Avoid sensitive activity on untrusted networks."
        ],
        "takeaway": "Secure network settings and careful connection choices help protect connected devices."
    },
    {
        "id": 27,
        "title": "Mobile Device Security",
        "category": "Device Security",
        "definition": "Mobile device security is the protection of smartphones and tablets against unauthorized access, malicious applications, data loss, and privacy risks.",
        "explanation": "Phones often contain email, banking applications, photos, contacts, and authentication tools. Their security depends on screen locks, updates, trusted applications, permission management, and safe network use.",
        "example": "A user installs an application from an official app store and checks its requested permissions before granting access.",
        "warning_signs": [
            "Unknown applications appear on the device.",
            "Applications request permissions unrelated to their purpose.",
            "Unexpected account login notifications.",
            "Security updates are repeatedly ignored."
        ],
        "prevention": [
            "Use a secure screen lock.",
            "Install applications from trusted stores.",
            "Review permissions and remove unused applications.",
            "Keep the operating system and apps updated."
        ],
        "takeaway": "Mobile devices need the same careful security practices as computers."
    },
    {
        "id": 28,
        "title": "Data Privacy and Protection",
        "category": "Privacy and Accounts",
        "definition": "Data privacy concerns how personal information is collected, used, stored, and shared. Data protection refers to measures that safeguard information against loss, misuse, or unauthorized access.",
        "explanation": "Personal data may include names, contact details, financial information, location information, and identification records. Organizations should collect only necessary data, restrict access, and handle information responsibly.",
        "example": "A student checks the privacy settings of an application and avoids giving it access to contacts when that permission is not needed.",
        "warning_signs": [
            "Applications request unnecessary personal information.",
            "Personal information is shared without clear permission.",
            "Unknown services request identity documents.",
            "Privacy settings or account permissions change unexpectedly."
        ],
        "prevention": [
            "Share only information that is necessary.",
            "Review privacy settings and permissions.",
            "Use secure services and trusted platforms.",
            "Report suspected exposure of personal information."
        ],
        "takeaway": "Limit unnecessary data sharing and protect personal information throughout its lifecycle."
    },
    {
        "id": 29,
        "title": "Phishing Detection Techniques",
        "category": "Detection and Analysis",
        "definition": "Phishing detection is the process of identifying suspicious messages, websites, and communication patterns that may be intended to deceive users.",
        "explanation": "Detection can combine sender checks, URL inspection, message-content analysis, domain reputation, email authentication results, and security tools. Automated detection can help, but it may produce false positives or miss new threats. Human verification remains important.",
        "example": "A security tool flags an email because its sender domain is unfamiliar and its link points to a website unrelated to the claimed organization. A user verifies the message before taking action.",
        "warning_signs": [
            "A mismatch between the sender and claimed organization.",
            "Suspicious domains or unexpected redirects.",
            "Urgent requests for confidential information.",
            "Unexpected attachments or unusual message content."
        ],
        "prevention": [
            "Use trusted email and URL analysis tools.",
            "Check domains and sender details independently.",
            "Keep detection tools and threat information updated.",
            "Treat automated results as guidance, not absolute proof."
        ],
        "takeaway": "Effective phishing detection combines technical indicators with careful human verification."
    },
    {
        "id": 30,
        "title": "Phishing Incident Response",
        "category": "Detection and Analysis",
        "definition": "Phishing incident response is the organized process of handling a suspected phishing event, limiting its impact, and helping restore secure operations.",
        "explanation": "An incident-response process commonly includes identification, reporting, containment, recovery, and lessons learned. The exact steps depend on the organization and the type of account or system involved. Users should follow their organization's security procedures.",
        "example": "An employee realizes that they entered account details on a suspicious website. They immediately report the incident to the IT team and follow the organization's account recovery instructions.",
        "warning_signs": [
            "A user reports entering information on a suspicious website.",
            "Unexpected account activity follows a suspicious message.",
            "Security alerts indicate possible unauthorized access.",
            "A suspicious message has reached multiple people."
        ],
        "prevention": [
            "Report suspected incidents quickly.",
            "Follow the organization's incident-response procedures.",
            "Use official account recovery and security channels.",
            "Document lessons learned and improve awareness."
        ],
        "takeaway": "Quick reporting and an organized response can reduce the impact of a phishing incident."
    }
]


# ============================================================
# HELPER: NORMALIZE LESSON ID
# ============================================================

def normalize_lesson_id(lesson_id):
    """Convert a valid lesson ID to an integer."""

    try:
        lesson_id = int(lesson_id)
    except (TypeError, ValueError):
        return None

    if 1 <= lesson_id <= len(LESSONS):
        return lesson_id

    return None


# ============================================================
# GET LESSON BY ID
# ============================================================

def get_lesson_by_id(lesson_id):
    """Return one lesson using its ID."""

    lesson_id = normalize_lesson_id(lesson_id)

    if lesson_id is None:
        return None

    return next(
        (
            lesson for lesson in LESSONS
            if lesson["id"] == lesson_id
        ),
        None
    )


# ============================================================
# GET TOTAL LESSONS
# ============================================================

def get_total_lessons():
    """Return the total number of learning modules."""

    return len(LESSONS)


# ============================================================
# GENERATE FIVE QUESTIONS FOR EACH LESSON
# ============================================================

def get_quiz_questions(lesson_id, user_id=None):
    """
    Generate five questions based on the selected lesson.

    The question order and option order remain consistent
    for the same user and lesson.
    """

    lesson_id = normalize_lesson_id(lesson_id)

    if lesson_id is None:
        return []

    lesson = get_lesson_by_id(lesson_id)

    if lesson is None:
        return []

    title = lesson["title"]
    definition = lesson["definition"]
    example = lesson["example"]
    warning = lesson["warning_signs"][0]
    prevention = lesson["prevention"][0]
    takeaway = lesson["takeaway"]

    questions = [
        {
            "question": f"What is the main concept of '{title}'?",
            "options": [
                definition,
                "A method of increasing internet speed.",
                "A technique for designing computer hardware.",
                "A process unrelated to information security."
            ],
            "answer": 0,
            "explanation": definition
        },
        {
            "question": f"Which situation is an example of '{title}'?",
            "options": [
                example,
                "Installing every available application without checking it.",
                "Sharing confidential information with an unknown person.",
                "Ignoring all security notifications."
            ],
            "answer": 0,
            "explanation": example
        },
        {
            "question": f"Which is an important warning sign related to '{title}'?",
            "options": [
                warning,
                "A user verifies information through an official channel.",
                "A user installs updates from a trusted source.",
                "A user follows the organization's security policy."
            ],
            "answer": 0,
            "explanation": warning
        },
        {
            "question": f"What is a recommended safety practice for '{title}'?",
            "options": [
                prevention,
                "Trust every unexpected message.",
                "Ignore security warnings.",
                "Share confidential information whenever requested."
            ],
            "answer": 0,
            "explanation": prevention
        },
        {
            "question": f"What is the key takeaway from '{title}'?",
            "options": [
                takeaway,
                "Security checks are unnecessary.",
                "Every website and message is automatically trustworthy.",
                "Users should ignore unusual account activity."
            ],
            "answer": 0,
            "explanation": takeaway
        }
    ]

    # Use a stable seed for each user and lesson.
    rng = random.Random(
        f"PhishGuard-{user_id}-{lesson_id}"
    )

    # Correct answers appear in different positions.
    answer_positions = [0, 1, 2, 3, 0]
    rng.shuffle(answer_positions)

    for question, correct_position in zip(
        questions,
        answer_positions
    ):

        options = question["options"]

        correct_answer = options[question["answer"]]

        wrong_answers = [
            option
            for index, option in enumerate(options)
            if index != question["answer"]
        ]

        rng.shuffle(wrong_answers)

        shuffled_options = list(wrong_answers)

        shuffled_options.insert(
            correct_position,
            correct_answer
        )

        question["options"] = shuffled_options
        question["answer"] = correct_position

    return questions


# ============================================================
# DATABASE INITIALIZATION AND MIGRATIONS
# ============================================================

def init_learning_db(get_db):
    """
    Create learning tables and migrate quiz_attempts.

    Existing quiz records are preserved.
    """

    with get_db() as conn:

        # Create lesson views table.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS lesson_views (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                lesson_id INTEGER NOT NULL,
                viewed_at TEXT NOT NULL,
                UNIQUE(user_id, lesson_id)
            )
        """)

        # Read existing quiz_attempts columns.
        columns = {
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(quiz_attempts)"
            ).fetchall()
        }

        # Add lesson_id if missing.
        if "lesson_id" not in columns:

            conn.execute("""
                ALTER TABLE quiz_attempts
                ADD COLUMN lesson_id INTEGER
            """)

        # Add passed if missing.
        if "passed" not in columns:

            conn.execute("""
                ALTER TABLE quiz_attempts
                ADD COLUMN passed INTEGER NOT NULL DEFAULT 0
            """)

        # Add total if missing.
        # The existing total_questions column is preserved.
        if "total" not in columns:

            conn.execute("""
                ALTER TABLE quiz_attempts
                ADD COLUMN total INTEGER NOT NULL DEFAULT 0
            """)

        conn.commit()
