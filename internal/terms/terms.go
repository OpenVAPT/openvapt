// Package terms is the single source of truth for how OpenVAPT describes
// itself and for the acknowledgements every user must accept. The command
// line tool and the website generator both read from here, so the wording a
// user agrees to on the website is word for word what the tool asks them to
// accept before a scan.
package terms

// Version changes whenever the acknowledgements, the tagline or the pillars
// change, because the CLI prints all of them together as the text the user
// accepts.
const Version = "2.0 (2026-12-23)"

// Tagline is the one-line positioning used in headers and banners.
const Tagline = "Free for personal, business and academic use, on your own servers, including production. Non-commercial. Open, source-available code built by AI Cybersecurity Engineers. Provided as is, without warranty of any kind, 100% at your own risk."

// Pillar is one part of the positioning, shown as a card on the website.
type Pillar struct {
	Title string
	Text  string
}

// Pillars explain the positioning in plain words.
var Pillars = []Pillar{
	{"Free for Personal and Business Use", "Free of charge for anyone: individuals, students, schools and companies. Nothing to pay, no account and no licence key."},
	{"Your Own Servers, Production Included", "Run it on personal, private and commercial production servers that you own or control, or that your company owns or controls and has authorised you to assess. For your own purposes only. Try it on a non-production system first, and keep backups."},
	{"100% at Your Own Risk", "It is a free gift, provided as is and as available, with no warranty or guarantee of any kind, no service level, no support obligation, and no indemnity or insurance cover. You alone carry every risk and every consequence. To the fullest extent the law allows, the developers accept no responsibility or liability."},
	{"Not for Sale or Services", "You may not sell it, and you may not provide any service to anyone else with anything from or produced by OpenVAPT, paid or unpaid."},
	{"Academic Project", "Made for learning and open review. It shows, in public, how a vulnerability assessment tool is designed, built and tested."},
	{"Non-Commercial Project", "Nothing is sold. The project is not a business, earns no money, accepts no payments or donations, and offers no paid or unpaid services, support or advice."},
	{"Built by AI Cybersecurity Engineers", "All code, tests, documentation, the website and the legal drafts were researched, developed and built by AI Cybersecurity Engineers (Claude by Anthropic, and OpenAI Codex) under the direction of the human project owner. They are AI systems, not people or registered engineers, and provide no professional service. It may contain mistakes and has not been audited by an independent human expert."},
	{"Open, Source-Available Code", "Every line of code is public on GitHub to read, study, review and improve within the licence. Licensed under the OpenVAPT Source-Available Licence 1.3, it is not \"open source\" in the formal OSI sense, because selling and providing services are not licensed."},
}

// Acknowledgements are the statements a user must accept. They are shown as
// a checklist before download on the website, and printed and accepted
// (by typing I ACCEPT, or with --accept-terms) before every scan. A typed
// answer is not stored or sent; a report records the command line, so it
// shows --accept-terms when that option was used.
var Acknowledgements = []string{
	"I have read, studied and understood the End User Licence Agreement, the Disclaimer, the Acceptable Use Policy, the Licence, the Teaching With OpenVAPT terms and Citing OpenVAPT.",
	"I understand that OpenVAPT is an academic, non-commercial project, made for learning and free to use on my own computers and servers, and that it is not a penetration test, an audit, a certification, a service or professional advice.",
	"I will download and use OpenVAPT only for my own use, personal or business, and only on computers and servers, including production servers, that I own or control, or that my employer owns or controls and has authorised me to assess.",
	"I will not sell OpenVAPT, include it in a product, or use it to provide services of any kind to anyone else, paid or unpaid.",
	"I understand that automated results can be wrong or incomplete, and that a report without findings does not prove a system is secure.",
	"I acknowledge, agree to and accept that I use OpenVAPT 100% at my own risk, on production servers too, and that I alone am responsible for every risk and every consequence, including damage, data loss, downtime, loss of business, security incidents and legal liability.",
	"I agree that OpenVAPT is a free gift, not given in the course of any business, provided as is and as available, without any warranty or guarantee, service level, support obligation, indemnity or insurance cover, and that, to the fullest extent the law allows, the developers and contributors owe me no duty and accept no responsibility or liability of any kind, and I release them from every claim.",
	"I am solely responsible for complying with all laws that apply to me wherever I am, including computer misuse, cyber security, data protection and export laws, such as the Computer Fraud and Abuse Act (United States), the Computer Misuse Act 1990 (United Kingdom), Directive 2013/40/EU (European Union) and the Computer Crimes Act 1997 (Malaysia).",
	"I understand that OpenVAPT's code, documentation, website and legal texts were researched, developed, built and reviewed by AI Cybersecurity Engineers (AI systems, not people or registered engineers) under the direction of the project owner, may contain mistakes, and have not been audited by a human security expert or drafted or reviewed by a human lawyer.",
	"I am at least 18 years old (or the age of majority where I live), or my parent or guardian has read these statements and accepts them for me in their own name; and where I act for an organisation, I am authorised to bind it.",
}

// AcceptPhrase is what a user types to accept the acknowledgements in the CLI.
const AcceptPhrase = "I ACCEPT"
