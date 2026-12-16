"""Original inline artwork for the offline workspace. All markup is static."""

SHIELD = '<path d="M24 3 42 10v12c0 11-7 18-18 23C13 40 6 33 6 22V10Z" fill="#103532"/>'
NODES = """<path stroke="#38BDF8" d="m14 27 10-13 10 13H14l10 7 10-7M24 14v20"/>
<g fill="#111827"><circle cx="14" cy="27" r="3"/><circle cx="34" cy="27" r="3"/>
<circle cx="24" cy="14" r="3"/><circle cx="24" cy="34" r="3"/></g>"""
ICONS = {
    "brand": SHIELD + NODES,
    "rca": SHIELD + '<path stroke="#38BDF8" d="M3 24h12l4-8 6 16 5-12 3 4h12"/>',
    "mesh": """<path d="M11 25H9a7 7 0 0 1 0-14 10 10 0 0 1 19 2 7 7 0 0 1 10 12h-2"/>
    <path stroke="#38BDF8" d="M12 21h24v17H12zM12 29h24M24 21v8m-6 0v9m12-9v9M4 38h8m24 0h8"/>
    <circle cx="4" cy="38" r="2"/><circle cx="44" cy="38" r="2"/>""",
    "nat": """<rect x="14" y="18" width="20" height="19" rx="4"/>
    <path d="M18 18v-6a6 6 0 0 1 12 0v6M24 26v5"/>
    <path stroke="#38BDF8" d="M2 23h9l-4-4m4 4-4 4M46 32h-9l4-4m-4 4 4 4"/>""",
    "bgp": """<g stroke="#38BDF8"><circle cx="7" cy="11" r="5"/><circle cx="41" cy="11" r="5"/>
    <circle cx="24" cy="41" r="4"/><path d="m10 15 6 6m22-6-6 6M24 32v5M13 11h22" stroke-dasharray="3 3"/></g>
    <rect x="10" y="20" width="28" height="12" rx="4"/><path d="M15 26h8m-3-3 3 3-3 3m13-3h-6m3-3-3 3 3 3"/>""",
    "endpoint": """<rect x="6" y="8" width="36" height="25" rx="3"/><path d="M24 33v7m-10 0h20"/>
    <path stroke="#38BDF8" d="m17 20 5 5 10-11"/>""",
    "cloud": """<path d="M12 36a10 10 0 1 1 0-20 13 13 0 0 1 25 3 9 9 0 1 1 0 17Z"/>
    <path stroke="#38BDF8" d="m16 24 8-6 8 6-8 6zM24 18v12"/>""",
    "audit": SHIELD + '<path stroke="#38BDF8" d="m15 24 6 6 13-15"/>',
}


def icon(name, size=44):
    return (
        f'<svg viewBox="0 0 48 48" width="{size}" height="{size}" aria-hidden="true" '
        'fill="none" stroke="#10B981" stroke-width="2.2" stroke-linecap="round" '
        f'stroke-linejoin="round">{ICONS[name]}</svg>'
    )


FLOW = (
    ("endpoint", "Endpoints / ZCC", "Device posture"),
    ("cloud", "Zscaler ZIA/ZPA", "Access policy"),
    ("mesh", "NGFW", "PAN-OS / Check Point / CloudGuard"),
    ("audit", "GRC DLP &amp; Audit Guard", "Evidence protection"),
    ("bgp", "AWS / Azure Core", "Cloud transit"),
)


def banner():
    """An illustrative workflow, including the separate evidence control."""
    stages = []
    for name, title, subtitle in FLOW:
        stages.append(
            f'<div class="flow-stage">{icon(name, 38)}<strong>{title}</strong>'
            f"<span>{subtitle}</span></div>"
        )
    arrow = """<svg class="flow-arrow" viewBox="0 0 32 12" width="32" height="12"
    fill="none" stroke="#38BDF8" stroke-width="1.6" aria-hidden="true">
    <path d="M1 6h29m-6-5 6 5-6 5"/></svg>"""
    return (
        '<div class="trust-flow" role="group" aria-label="Illustrative Zero Trust workflow">'
        + arrow.join(stages)
        + "</div>"
    )
