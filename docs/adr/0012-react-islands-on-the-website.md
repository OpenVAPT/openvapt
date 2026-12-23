# ADR 0012: React Islands on the Website

Status: Accepted (2026-12-23, the owner's decision in chat: "tailwind, react").

## Decision
The website stays a static site made by `cmd/sitegen`. React is used only for small interactive parts of a page (an island), built from `site/src/` by TypeScript and esbuild into one self-hosted file. The first is the check chart on the home page (`site/src/field.tsx`, `assets/field.js`).

An island may only improve what is already in the HTML. Every word, number and link must be readable without it, because readers without JavaScript, search engines, AI tools and the Markdown twins read the HTML.

## Reason
The owner asked for a modern site with React and animation. A single-page React application would hide the content from readers without JavaScript and need a server or a pre-rendering step that the generator already does.

## Consequences
React, React DOM and esbuild become build-time packages of the website, pinned to exact versions, installed with scripts disabled, and credited in CREDITS.md. Nothing of them enters the openvapt program. The strict Content Security Policy (`script-src 'self'`) is unchanged. Animation follows the reader's reduced-motion setting.
