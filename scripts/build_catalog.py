"""Build web/public/catalog.json by scanning curated open-source GitHub skills."""

from __future__ import annotations

import io
import json
import re
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from skill_scanner import __version__
from skill_scanner.frontmatter import parse_frontmatter
from skill_scanner.pipeline import scan_target_detailed
from skill_scanner.sanitizer import discover_skill_candidates

CATEGORIES = [
    "Software Engineering",
    "UI/UX & Design",
    "Marketing & Copy",
    "Product & Growth",
    "Dev & Cloud",
]

# Ordered curation map: (owner/repo, candidate_slug_or_subpath, category, display_name_override, description_override, featured_rank)
# Wait: if candidate_slug matches discovered slug (case-insensitive) OR subpath basename, we include it!
CURATED_SPECS: list[tuple[str, str, str, str | None, str | None]] = [
    # Flagship cross-category picks first (defines Featured sort order)
    ("blader/humanizer", "humanizer", "Marketing & Copy", "Humanizer", "Strip AI writing patterns, throat-clearing, and filler from Markdown or prose."),
    ("coreyhaines31/marketingskills", "copywriting", "Marketing & Copy", "Copywriting", "Write conversion-focused homepage, landing page, and product copy."),
    ("nextlevelbuilder/ui-ux-pro-max-skill", "ui-ux-pro-max", "UI/UX & Design", "UI/UX Pro Max", "Design system rules, color palettes, typography pairings, and layout checks."),
    ("anthropics/skills", "frontend-design", "UI/UX & Design", "Frontend Design", "Guide distinctive web layouts, visual hierarchy, and non-generic component styling."),
    ("multica-ai/andrej-karpathy-skills", "karpathy-guidelines", "Software Engineering", "Karpathy Guidelines", "Coding discipline rules against overengineering, silent assumptions, and scope creep."),
    ("vercel-labs/agent-skills", "vercel-react-best-practices", "Software Engineering", "React Best Practices", "Next.js and React performance patterns from Vercel Engineering."),
    ("vercel-labs/agent-skills", "react-best-practices", "Software Engineering", "React Best Practices", "Next.js and React performance patterns from Vercel Engineering."),
    ("cloudflare/skills", "workers-best-practices", "Dev & Cloud", "Workers Best Practices", "Production architecture and runtime patterns for Cloudflare Workers."),
    ("supabase/agent-skills", "supabase-postgres-best-practices", "Dev & Cloud", "Supabase Postgres Best Practices", "Schema design, indexing, RLS policies, and query tuning for Postgres."),
    ("anthropics/skills", "webapp-testing", "Software Engineering", "Webapp Testing", "Automated Playwright browser testing helper for local web apps."),
    ("obra/superpowers", "brainstorming", "Software Engineering", "Brainstorming", "Structured design exploration before writing implementation code."),
    ("Prathyum/skill-scanner", "skill-scanner", "Software Engineering", "Skill Scanner", "Scan third-party agent skills for prompt injection, hooks, and unsafe scripts."),

    # Software Engineering
    ("obra/superpowers", "test-driven-development", "Software Engineering", "Test-Driven Development", "Red-green-refactor workflow before writing production code."),
    ("obra/superpowers", "systematic-debugging", "Software Engineering", "Systematic Debugging", "Root-cause reproduction checklist before applying code fixes."),
    ("obra/superpowers", "writing-plans", "Software Engineering", "Writing Plans", "Break multi-step software specs into verifiable implementation tasks."),
    ("obra/superpowers", "executing-plans", "Software Engineering", "Executing Plans", "Run approved engineering plans step by step with checkpoint checks."),
    ("obra/superpowers", "verification-before-completion", "Software Engineering", "Verification Before Completion", "Require fresh command and test evidence before claiming work is done."),
    ("obra/superpowers", "requesting-code-review", "Software Engineering", "Requesting Code Review", "Prepare scoped diffs and verification context for code reviewers."),
    ("obra/superpowers", "receiving-code-review", "Software Engineering", "Receiving Code Review", "Verify review feedback technically instead of blind acceptance."),
    ("obra/superpowers", "subagent-driven-development", "Software Engineering", "Subagent-Driven Development", "Dispatch independent implementation tasks across focused subagents."),
    ("obra/superpowers", "using-git-worktrees", "Software Engineering", "Using Git Worktrees", "Isolate feature branches in clean worktrees before making edits."),
    ("obra/superpowers", "dispatching-parallel-agents", "Software Engineering", "Dispatching Parallel Agents", "Split independent bugfixes or investigations across parallel runs."),
    ("obra/superpowers", "finishing-a-development-branch", "Software Engineering", "Finishing a Branch", "Validate tests, clean up worktrees, and merge or open a PR safely."),
    ("vercel-labs/agent-skills", "vercel-composition-patterns", "Software Engineering", "React Composition Patterns", "Flexible React component composition APIs without boolean prop sprawl."),
    ("vercel-labs/agent-skills", "composition-patterns", "Software Engineering", "React Composition Patterns", "Flexible React component composition APIs without boolean prop sprawl."),
    ("vercel-labs/agent-skills", "vercel-react-native-skills", "Software Engineering", "React Native Skills", "Performance, navigation, and native module guidelines for React Native."),
    ("vercel-labs/agent-skills", "react-native-guidelines", "Software Engineering", "React Native Guidelines", "Performance, navigation, and native module guidelines for React Native."),
    ("anthropics/skills", "mcp-builder", "Software Engineering", "MCP Builder", "Design and build Model Context Protocol servers in TypeScript or Python."),
    ("anthropics/skills", "skill-creator", "Software Engineering", "Skill Creator", "Author, benchmark, and iterate on structured SKILL.md workflows."),

    # UI/UX & Design
    ("vercel-labs/agent-skills", "web-design-guidelines", "UI/UX & Design", "Web Design Guidelines", "Audit web interfaces for accessibility, contrast, focus states, and UX hygiene."),
    ("nextlevelbuilder/ui-ux-pro-max-skill", "design-system", "UI/UX & Design", "Design System", "Three-layer CSS design tokens, spacing scales, and component specs."),
    ("nextlevelbuilder/ui-ux-pro-max-skill", "ui-styling", "UI/UX & Design", "UI Styling", "Accessible shadcn/ui, Radix, and Tailwind CSS styling guidelines."),
    ("nextlevelbuilder/ui-ux-pro-max-skill", "banner-design", "UI/UX & Design", "Banner Design", "Art direction and layout specs for hero, social, and display banners."),
    ("nextlevelbuilder/ui-ux-pro-max-skill", "slides", "UI/UX & Design", "HTML Slides", "Build responsive HTML presentations with structured layouts and charts."),
    ("nextlevelbuilder/ui-ux-pro-max-skill", "brand", "UI/UX & Design", "Brand Identity", "Maintain consistent brand voice, visual identity tokens, and assets."),
    ("anthropics/skills", "canvas-design", "UI/UX & Design", "Canvas Design", "Compose print-quality posters, layouts, and visual artifacts as PDF or PNG."),
    ("anthropics/skills", "theme-factory", "UI/UX & Design", "Theme Factory", "Apply cohesive color palettes and font pairings across docs and slides."),
    ("anthropics/skills", "web-artifacts-builder", "UI/UX & Design", "Web Artifacts Builder", "Bundle interactive React and Tailwind web artifacts into single HTML outputs."),
    ("anthropics/skills", "brand-guidelines", "UI/UX & Design", "Brand Guidelines", "Apply official brand colors, typography, and layout spacing rules."),
    ("anthropics/skills", "algorithmic-art", "UI/UX & Design", "Algorithmic Art", "Generate seeded generative p5.js visuals and interactive canvas sketches."),

    # Marketing & Copy
    ("coreyhaines31/marketingskills", "copy-editing", "Marketing & Copy", "Copy Editing", "Tighten drafts, cut filler words, and improve clarity across marketing copy."),
    ("coreyhaines31/marketingskills", "cro", "Marketing & Copy", "Landing Page CRO", "Audit landing and product pages to improve messaging and conversion rates."),
    ("coreyhaines31/marketingskills", "seo-audit", "Marketing & Copy", "SEO Audit", "Inspect crawlability, on-page structure, metadata, and technical SEO gaps."),
    ("coreyhaines31/marketingskills", "launch", "Marketing & Copy", "Launch Strategy", "Plan product launches, announcements, and release distribution channels."),
    ("coreyhaines31/marketingskills", "pricing", "Marketing & Copy", "Pricing Strategy", "Structure SaaS tiers, packaging, value metrics, and pricing pages."),
    ("coreyhaines31/marketingskills", "emails", "Marketing & Copy", "Email Sequences", "Draft lifecycle, onboarding, and drip email flows with clear calls to action."),
    ("coreyhaines31/marketingskills", "social", "Marketing & Copy", "Social Content", "Turn product updates and insights into platform-native social posts."),
    ("coreyhaines31/marketingskills", "content-strategy", "Marketing & Copy", "Content Strategy", "Prioritize high-intent editorial topics and searchable product guides."),
    ("coreyhaines31/marketingskills", "competitors", "Marketing & Copy", "Competitor Alternatives", "Write factual, fair comparison and alternative pages for buyers."),
    ("coreyhaines31/marketingskills", "product-marketing", "Marketing & Copy", "Product Marketing Brief", "Capture positioning, audience segments, and messaging in a reusable brief."),
    ("coreyhaines31/marketingskills", "marketing-ideas", "Marketing & Copy", "Marketing Ideas", "Evaluate practical acquisition, community, and distribution channels."),
    ("coreyhaines31/marketingskills", "marketing-psychology", "Marketing & Copy", "Marketing Psychology", "Apply behavioral principles ethically to product framing and UX copy."),
    ("coreyhaines31/marketingskills", "programmatic-seo", "Marketing & Copy", "Programmatic SEO", "Design template-driven landing pages without thin or duplicate content."),
    ("coreyhaines31/marketingskills", "ads", "Marketing & Copy", "Paid Ads", "Plan search and social ad campaigns, creative testing, and landing alignment."),
    ("coreyhaines31/marketingskills", "ai-seo", "Marketing & Copy", "AI Search Optimization", "Structure product answers and citations for AI answer engines."),
    ("coreyhaines31/marketingskills", "cold-email", "Marketing & Copy", "Cold Email", "Write concise B2B outreach grounded in real prospect context."),
    ("anthropics/skills", "doc-coauthoring", "Marketing & Copy", "Doc Co-Authoring", "Structured three-stage workflow for drafting specs, briefs, and proposals."),
    ("anthropics/skills", "internal-comms", "Marketing & Copy", "Internal Comms", "Format status reports, newsletters, and FAQ updates cleanly."),

    # Product & Growth
    ("coreyhaines31/marketingskills", "onboarding", "Product & Growth", "Onboarding CRO", "Improve first-run activation, empty states, and time to first value."),
    ("coreyhaines31/marketingskills", "signup", "Product & Growth", "Signup Flow CRO", "Reduce friction in registration, trial signup, and account setup flows."),
    ("coreyhaines31/marketingskills", "paywalls", "Product & Growth", "Paywall & Upgrade CRO", "Design clear in-app upgrade prompts and feature gating."),
    ("coreyhaines31/marketingskills", "ab-testing", "Product & Growth", "A/B Test Setup", "Define hypotheses, sample sizes, metrics, and instrumentation for experiments."),
    ("coreyhaines31/marketingskills", "analytics", "Product & Growth", "Analytics & Funnels", "Plan event taxonomies, conversion funnels, and clean telemetry schemas."),
    ("coreyhaines31/marketingskills", "free-tools", "Product & Growth", "Free Tool Strategy", "Scope calculators and utilities that attract organic product traffic."),
    ("coreyhaines31/marketingskills", "referrals", "Product & Growth", "Referral Program", "Structure user-invite loops, rewards, and referral attribution."),
    ("coreyhaines31/marketingskills", "churn-prevention", "Product & Growth", "Churn Prevention", "Design cancellation flows, pause options, and save offers."),
    ("coreyhaines31/marketingskills", "customer-research", "Product & Growth", "Customer Research", "Synthesize user interviews, support logs, and discovery patterns."),
    ("coreyhaines31/marketingskills", "revops", "Product & Growth", "Revenue Operations", "Connect lead lifecycle stages, routing rules, and billing signals."),
    ("anthropics/skills", "docx", "Product & Growth", "DOCX Workflow", "Create, edit, and review formatted Word documents cleanly."),
    ("anthropics/skills", "pdf", "Product & Growth", "PDF Toolkit", "Extract tables, merge pages, and generate structured PDF deliverables."),
    ("anthropics/skills", "pptx", "Product & Growth", "Slide Decks (PPTX)", "Build and refine clean slide presentations from outlines or templates."),
    ("anthropics/skills", "xlsx", "Product & Growth", "Spreadsheets (XLSX)", "Build audited financial models and spreadsheets with verified formulas."),

    # Dev & Cloud
    ("cloudflare/skills", "wrangler", "Dev & Cloud", "Wrangler CLI", "Configure, develop locally, and deploy Cloudflare Workers projects."),
    ("cloudflare/skills", "durable-objects", "Dev & Cloud", "Durable Objects", "Build stateful actors, SQLite storage, and WebSockets on Cloudflare."),
    ("cloudflare/skills", "agents-sdk", "Dev & Cloud", "Cloudflare Agents SDK", "Build stateful AI agents with scheduling, MCP, and realtime APIs."),
    ("cloudflare/skills", "web-perf", "Dev & Cloud", "Web Performance", "Audit Core Web Vitals, TTFB, hydration, and asset caching bottlenecks."),
    ("cloudflare/skills", "nextjs-on-cloudflare", "Dev & Cloud", "Next.js on Cloudflare", "Deploy and configure Next.js applications on Cloudflare Workers."),
    ("cloudflare/skills", "cloudflare", "Dev & Cloud", "Cloudflare Architecture", "Choose the right Cloudflare runtime, storage, and networking primitives."),
    ("cloudflare/skills", "cloudflare-app-bootstrap", "Dev & Cloud", "Cloudflare App Bootstrap", "Wire bindings, local state, and request checks for Workers apps."),
    ("cloudflare/skills", "cloudflare-one", "Dev & Cloud", "Cloudflare One Zero Trust", "Configure Zero Trust policies, Access tokens, and service auth."),
    ("cloudflare/skills", "turnstile-spin", "Dev & Cloud", "Turnstile Verification", "Integrate Cloudflare Turnstile widgets and server-side token checks."),
    ("cloudflare/skills", "workers-development", "Dev & Cloud", "Workers Local Dev", "Debug Workers routes, bindings, and traces in local dev servers."),
    ("supabase/agent-skills", "supabase", "Dev & Cloud", "Supabase Workflow", "Manage Supabase projects, migrations, Auth, and Edge Functions safely."),
    ("vercel-labs/agent-skills", "deploy-to-vercel", "Dev & Cloud", "Deploy to Vercel", "Package and deploy web projects cleanly to Vercel."),
]


def _humanize_slug(slug: str) -> str:
    return " ".join(part.capitalize() for part in re.split(r"[-_]+", slug) if part)


def _clean_description(raw: object, fallback_name: str) -> str:
    text = re.sub(r"\s+", " ", str(raw or "")).strip()
    text = text.replace("\u2014", " - ").replace("\u2013", "-")
    text = re.sub(r"\s+-\s+", ", ", text)
    if not text:
        return f"Procedural skill instructions for {fallback_name}."
    if len(text) <= 155:
        return text
    cut = text[:152].rsplit(" ", 1)[0].rstrip(".,;:")
    return f"{cut}..."


def _resolve_default_branch(owner_repo: str) -> str:
    api_url = f"https://api.github.com/repos/{owner_repo}"
    req = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "skill-scanner-catalog-builder/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            meta = json.loads(resp.read().decode("utf-8"))
            branch = str(meta.get("default_branch") or "").strip()
            if branch:
                return branch
    except (urllib.error.URLError, OSError, ValueError):
        pass
    return "main"


def _download_repo_tarball(owner_repo: str) -> tuple[str, Path, tempfile.TemporaryDirectory[str]]:
    branch = _resolve_default_branch(owner_repo)
    url = f"https://github.com/{owner_repo}/archive/refs/heads/{branch}.tar.gz"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "skill-scanner-catalog-builder/1.0"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw_bytes = resp.read()

    tmp_dir = tempfile.TemporaryDirectory(prefix="skill-catalog-")
    dest_root = Path(tmp_dir.name).resolve()

    with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
        members = tf.getmembers()
        if not members:
            raise RuntimeError(f"Empty tarball for {owner_repo}")
        top_prefix = members[0].name.split("/", 1)[0]
        for member in members:
            if not (member.isfile() or member.isdir()):
                continue
            rel = member.name
            if top_prefix and (rel == top_prefix or rel.startswith(f"{top_prefix}/")):
                rel = rel[len(top_prefix) :].lstrip("/")
            if not rel:
                continue
            out_path = (dest_root / rel).resolve()
            if not out_path.is_relative_to(dest_root):
                continue
            if member.isdir():
                out_path.mkdir(parents=True, exist_ok=True)
            else:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is not None:
                    out_path.write_bytes(extracted.read())

    return branch, dest_root, tmp_dir


def main() -> int:
    repos_needed = sorted({spec[0] for spec in CURATED_SPECS})
    repo_cache: dict[str, tuple[str, Path, tempfile.TemporaryDirectory[str], dict[str, dict[str, str]]]] = {}

    try:
        for owner_repo in repos_needed:
            print(f"[fetch] {owner_repo} ...", flush=True)
            try:
                branch, root_path, tmp_dir = _download_repo_tarball(owner_repo)
            except (urllib.error.URLError, OSError, RuntimeError, tarfile.TarError) as exc:
                print(f"[warn] failed fetching {owner_repo}: {exc}", flush=True)
                continue

            discovered = discover_skill_candidates(root_path)
            by_key: dict[str, dict[str, str]] = {}
            for item in discovered:
                slug = item["slug"]
                subpath = item["subpath"]
                by_key[slug.lower()] = item
                by_key[Path(subpath).name.lower()] = item
                by_key[subpath.lower()] = item

            print(
                f"  branch={branch}, discovered={len(discovered)} ({', '.join(c['slug'] for c in discovered[:10])}{'...' if len(discovered) > 10 else ''})",
                flush=True,
            )
            repo_cache[owner_repo] = (branch, root_path, tmp_dir, by_key)

        skills_out: list[dict[str, object]] = []
        seen_urls: set[str] = set()

        for owner_repo, target_slug, category, name_override, desc_override in CURATED_SPECS:
            repo_entry = repo_cache.get(owner_repo)
            if not repo_entry:
                continue
            branch, root_path, _tmp, by_key = repo_entry
            matched = by_key.get(target_slug.lower())
            if matched is None:
                print(f"[skip] missing {target_slug} in {owner_repo}", flush=True)
                continue

            subpath = matched["subpath"]
            slug = matched["slug"]
            github_url = (
                f"https://github.com/{owner_repo}/tree/{branch}"
                if subpath == "."
                else f"https://github.com/{owner_repo}/tree/{branch}/{subpath}"
            )
            if github_url in seen_urls:
                continue
            seen_urls.add(github_url)

            skill_dir = (root_path / subpath).resolve()
            skill_md = skill_dir / "SKILL.md"
            fm, _body, _warn = parse_frontmatter(skill_md.read_text(encoding="utf-8", errors="replace"))
            report, _files, _cands = scan_target_detailed(str(skill_dir), write_receipt_file=False)

            display_name = name_override or _humanize_slug(slug)
            description = desc_override or _clean_description(fm.get("description"), display_name)

            skills_out.append(
                {
                    "id": f"{owner_repo}:{slug}",
                    "slug": slug,
                    "name": display_name,
                    "repo": owner_repo,
                    "category": category,
                    "description": description,
                    "url": github_url,
                    "verdict": str(report.verdict),
                    "score": int(report.score),
                    "finding_count": len(report.findings),
                    "file_count": int(report.file_count),
                }
            )
            print(
                f"  [scan] {display_name:32s} {str(report.verdict):5s} {report.score:3d}/100 ({len(report.findings)} findings, {report.file_count} files)",
                flush=True,
            )

        verdict_counts = {
            "PASS": sum(1 for s in skills_out if s["verdict"] == "PASS"),
            "WARN": sum(1 for s in skills_out if s["verdict"] == "WARN"),
            "BLOCK": sum(1 for s in skills_out if s["verdict"] == "BLOCK"),
        }
        category_counts = {
            cat: sum(1 for s in skills_out if s["category"] == cat)
            for cat in CATEGORIES
        }

        payload = {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "scanner_version": __version__,
            "total_skills": len(skills_out),
            "verdict_counts": verdict_counts,
            "categories": CATEGORIES,
            "category_counts": category_counts,
            "skills": skills_out,
        }

        out_path = ROOT_DIR / "web" / "public" / "catalog.json"
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(
            f"\nWrote {len(skills_out)} skills to {out_path} | verdicts={verdict_counts} | categories={category_counts}",
            flush=True,
        )
        return 0 if len(skills_out) >= 50 else 1
    finally:
        for _branch, _root, tmp_dir, _by_key in repo_cache.values():
            tmp_dir.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
