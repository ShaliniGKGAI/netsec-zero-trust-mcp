"""Offline reference notes. No telemetry, execution or model dependencies."""

import re
from dataclasses import dataclass

INTRO = """I'm NetSec Engineering Copilot, an offline assistant for Principal Network Security Engineer workflows.

• Multi-vendor RCA and packet triage. I correlate supplied observations and show which fields support a finding.
• Business and WAN-aligned architecture design. I map service requirements to routing, HA and segmentation decisions.
• GitOps configuration generation. I gather NAT, BGP, route and security policy inputs before drafting changes for peer review.
• Financial GRC audit protection. I redact sensitive evidence, pseudonymize IPs and record calls in a hash chain. Use synthetic data for drafts.

Try one of these prompts or attach a sanitized capture."""
EXAMPLES = [
    "Investigate a 403 on the billing API",
    "Design a PCI-DSS payment network across AWS and Azure",
    "Configure FortiGate BGP",
    "Compare SNAT and DNAT",
]
# Match all applicable topics so cross-platform comparisons retain both perspectives.
TOPICS = (
    (
        r"palo alto(?: networks)?|pan-?os|panorama|prisma access|sp3|(?:app|content|user)-id|globalprotect|vm-series|ssl forward proxy",
        """Palo Alto Networks
PAN-OS is the firewall operating system. Panorama centralizes policy and device management. Prisma Access delivers cloud security for remote users and sites, while GlobalProtect connects endpoints.

Single-Pass Parallel Processing (SP3) shares packet decoding across inspection functions. App-ID classifies the application even on a nonstandard port. User-ID associates activity with identity. Content-ID checks content for threats. SSL Forward Proxy terminates and re-establishes TLS for inspection, so client trust and certificate pinning matter. For VM-Series behind AWS GWLB, trace both directions through the inspection endpoints before evaluating policy.""",
        "https://media.paloaltonetworks.com/documents/Single_Pass_Parallel_Processing_Architecture.pdf",
    ),
    (
        r"check ?point|gaia|smartconsole|clusterxl|cloudguard(?! appsec)|fw monitor|dynamic objects?|geneve",
        """Check Point
Gaia hosts the gateway. Administrators use SmartConsole to manage objects and publish policy through Security Management. The gateway enforces installed policy using Stateful Inspection in the kernel. Compare the installed policy revision with the intended revision. Use fw monitor observations at inspection points to distinguish ingress from forwarding.

ClusterXL synchronizes eligible session state across HA members. Check sync health separately from member status. CloudGuard Network Security behind AWS GWLB receives Geneve-encapsulated traffic. Compare the inner tuple and effective Dynamic Objects or cloud tag membership at the gateway with management's intended scope.""",
        "https://sc1.checkpoint.com/documents/IaaS/WebAdminGuides/EN/CP_CloudGuard_Network_for_AWS_Gateway_Load_Balancer_ASG/Content/Topics-AWS-GWLB-ASG-DG/Traffic-Flows-Two-Arm-GWLB-Security-VPC-for-TGW.htm",
    ),
    (
        r"fortinet|fortigate|fortios|fortimanager|vdoms?|spu",
        """Fortinet
FortiGate runs FortiOS. FortiManager centralizes configuration and policy packages. VDOMs isolate routing and policy contexts, so identify the ingress VDOM before checking route and rule selection. Eligible sessions can use SPU hardware offloading. A CPU capture can miss accelerated packets. Compare session counters and offload status before declaring packet loss.""",
        "https://docs.fortinet.com/document/fortigate/7.6.6/hardware-acceleration/499047/changing-the-policy-offload-level",
    ),
    (
        r"juniper|srx|junos|rt_flow\w*",
        """Juniper SRX
Junos flow processing uses the first packet to establish session state. Ingress interface determines the source zone and forwarding lookup determines the egress zone. Match policy across that pair of zones. Correlate RT_FLOW_SESSION_CREATE and RT_FLOW_SESSION_CLOSE by session ID and time. A RT_FLOW_SESSION_DENY event records a rejected attempt. Missing close logs alone cannot establish why traffic stopped.""",
        "https://www.juniper.net/documentation/us/en/software/junos/flow-packet-processing/",
    ),
    (
        r"zscaler|zia|zpa|zcc|app connectors?|synthetic (?:ip|dns)|zero trust exchange",
        """Zscaler Zero Trust Exchange
ZIA is an inline proxy for internet and SaaS access. It can inspect SSL/TLS traffic and enforce web policy. ZPA brokers access to specific private applications. With Client Connector (ZCC), a matching DNS lookup can return a synthetic address from shared CGNAT space (for example 100.64.x.x). That address represents the application to the client. Resolve the real destination from the connector network.

App Connectors initiate outbound TLS tunnels to the service. Check ZCC posture and identity, app segment and port matching, then connector DNS and server reachability. For a public URL start with ZIA forwarding and web policy. For a private hostname start with ZPA steering.""",
        "https://help.zscaler.com/zpa",
    ),
    (
        r"waf|cloudflare|appsec|owasp|crs|sizerestrictions_body|403",
        """Web application firewalls
A 403 can originate at a proxy, WAF or application. Correlate the request ID, URI, method and terminating action. The OWASP Top 10 describes risk categories. The OWASP Core Rule Set (CRS) implements detection rules. Cloudflare managed rules and CloudGuard AppSec have their own enforcement settings.

AWS WAF's common rule set includes SizeRestrictions_BODY for bodies over 8,192 bytes. The integration's body inspection ceiling and oversize handling are separate controls. For a suspected false positive, replay a sanitized request in Count or Detect mode. Scope any exception to the exact rule, path and method, retain other checks and validate negative cases before Prevent mode.""",
        "https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html",
    ),
    (
        r"bgp|ebgp|ibgp|local pref(?:erence)?|as[- ]path|med|bfd|graceful restart",
        """BGP path selection
First check route eligibility and next-hop reachability. With earlier attributes equal, higher Local Preference favors an exit within the AS, shorter AS-Path is generally preferred and lower MED can influence entry, normally among paths from the same neighboring AS. Verify platform-specific policy and tie breakers.

BFD detects forwarding failures quickly. Graceful restart can retain stale routes during a control-plane restart. Test these together so a dead forwarding path is withdrawn while a healthy restart preserves traffic.""",
        "https://docs.manage.security.cisco.com/cdfmc/c_bgp_path_selection.html",
    ),
    (
        r"nat|snat|dipp|dnat|static nat",
        """NAT direction and mapping
SNAT rewrites the source, typically for outbound traffic. Dynamic IP and Port (DIPP) multiplexes clients onto shared addresses using translated ports. Check port capacity and preserve translation logs for attribution.

DNAT rewrites the destination, often mapping a public VIP to a private service. Static NAT describes a fixed mapping and can apply in either direction. Record the original and translated tuples, confirm which addresses the platform uses for policy, and trace the reverse path through the same translation state. Translation alone grants no access.""",
        "https://www.rfc-editor.org/rfc/rfc3022",
    ),
    (
        r"tgw|transit gateway|appliance mode|asymmetr\w*|gwlb|stateful|tcp reset|rst",
        """Stateful inspection and symmetry
A return packet reaching a different stateful appliance can miss the session created on ingress. Compare both directions at the inside and outside interfaces, accounting for NAT. AWS Transit Gateway appliance mode pins a flow to an interface of the inspection VPC attachment. Verify both route tables and GWLB endpoint paths as well. A TCP reset by itself does not identify the sender.""",
        "https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html",
    ),
    (
        r"azure|udrs?|nva|pbr|policy[- ]based routing|static rout\w*|routes?|routing",
        """Routing and Azure inspection
A static route selects a next hop for a destination prefix. Policy-based routing can also steer by source or service. Check the active forwarding table in the correct VRF and test failure of the preferred path.

In Azure, a user-defined route (UDR) for 0.0.0.0/0 can use a virtual appliance (NVA) as next hop. More-specific routes can take precedence. Inspect effective routes on both subnets, IP forwarding and the NVA return path before assuming all traffic traverses inspection.""",
        "https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview",
    ),
    (
        r"mss|mtu|ipsec|gre|pmtud",
        """TCP MSS and tunnel overhead
IPsec and GRE consume part of the link MTU. Measure the effective inner path MTU and subtract inner IP and TCP header sizes to determine a safe MSS. Check SYN and SYN-ACK options in both directions. Clamping the advertised MSS affects new TCP sessions only. Validate path MTU discovery and ICMP feedback separately for non-TCP traffic.""",
        "https://www.rfc-editor.org/rfc/rfc6691",
    ),
)
# The owner is a suggested accountability boundary, never a claim about an organization.
CORE, VPN, SASE, WAN, EDGE, AI = (
    "Core protocols",
    "VPN",
    "SASE",
    "Hybrid WAN",
    "Firewall and WAF",
    "AI and MCP",
)
TSHARK = "https://www.wireshark.org/docs/man-pages/tshark.html"
RFC = "https://www.rfc-editor.org/rfc/rfc"


@dataclass(frozen=True)
class Topic:
    name: str
    aliases: str
    purpose: str
    placement: str
    owner: str
    mechanics: str
    packet_filter: str
    reference: str

    @property
    def command(self):
        if not self.packet_filter:
            return 'python -c "from netsec_mcp.grc_guard import verify; print(len(verify()))"'
        return f'tshark -n -r capture.pcapng -Y "{self.packet_filter}" -c 200'


CATALOG = {
    CORE: [
        Topic(
            "DNS",
            "dns|domain name system",
            "Resolve names to records",
            "Stub resolver, recursive cache and authoritative servers",
            "DNS operations",
            "Compare A and AAAA answers, response codes and TTL. Caching lowers latency but can prolong stale answers. Split DNS can intentionally differ by client network.",
            "dns",
            RFC + "1034",
        ),
        Topic(
            "IP / CIDR",
            "ip|ipv4|ipv6|cidr|subnets?",
            "Address hosts and aggregate routes",
            "Host interface and router forwarding table",
            "IPAM and routing",
            "A prefix length counts network bits. For IPv4 a /24 covers 256 addresses. Longest matching prefix wins in destination forwarding. Aggregation can hide a missing component route.",
            "ip || ipv6",
            RFC + "4632",
        ),
        Topic(
            "ARP",
            "arp",
            "Resolve a local IPv4 next hop to a MAC",
            "Within a broadcast domain",
            "LAN operations",
            "An ARP request asks for the link-layer address. For remote destinations look up the gateway, not the remote server. Compare replies with cache entries and VLAN membership.",
            "arp",
            RFC + "826",
        ),
        Topic(
            "TCP",
            "tcp|three.way handshake|3.way handshake",
            "Deliver an ordered reliable byte stream",
            "Transport endpoints and stateful middleboxes",
            "Host and network engineering",
            "SYN, SYN-ACK and ACK establish sequence state. MSS advertised in each SYN bounds the peer's TCP payload. Retransmission improves reliability but ordered delivery can delay later bytes.",
            "tcp",
            RFC + "9293",
        ),
        Topic(
            "MSS",
            "mss|mtu|pmtud",
            "Bound TCP segment size",
            "SYN options at endpoints or tunnel edges",
            "WAN engineering",
            "Compare advertised MSS against inner MTU less IP and TCP headers. A smaller MSS costs extra packets but can avoid fragmentation.",
            "tcp.flags.syn == 1",
            RFC + "6691",
        ),
        Topic(
            "UDP",
            "udp",
            "Carry independent datagrams",
            "Transport endpoints",
            "Application and network teams",
            "No transport handshake or delivery guarantee. The application decides how to handle loss and ordering. Check replies and state expiry separately.",
            "udp",
            RFC + "768",
        ),
        Topic(
            "QUIC",
            "quic|http/3",
            "Multiplex secure streams",
            "HTTP/3 endpoints over UDP",
            "Application edge",
            "QUIC integrates TLS 1.3 negotiation and per-stream ordering. Loss on one stream need not stall others. Encrypted transport limits passive inspection.",
            "quic",
            RFC + "9000",
        ),
        Topic(
            "BGP",
            "e?bgp|ibgp|local pref(?:erence)?|as.path|med|bfd",
            "Exchange reachability under policy",
            "Inter-AS edges and internal peers",
            "Core WAN",
            "Check neighbor establishment, advertised and accepted prefixes and next-hop resolution. Policy provides control at the cost of convergence complexity.",
            "bgp || tcp.port == 179",
            RFC + "4271",
        ),
        Topic(
            "TLS 1.2",
            r"tls\s*1\.2|1\.2(?= vs)",
            "Protect application data",
            "Client and service or proxy",
            "PKI and application owners",
            "A full TLS 1.2 handshake usually takes two round trips. Check negotiated suite and certificate chain. Legacy compatibility requires deliberate suite restrictions.",
            "tls",
            RFC + "5246",
        ),
        Topic(
            "TLS 1.3",
            r"tls\s*1\.3|(?<=vs )1\.3|(?<=versus )1\.3|(?<=and )1\.3",
            "Reduce handshake latency and legacy choices",
            "Client and service or proxy",
            "PKI and application owners",
            "A typical full handshake takes one round trip. Most handshake messages after ServerHello are encrypted. Early data has replay risk.",
            "tls",
            RFC + "8446",
        ),
        Topic(
            "TLS / PKI",
            r"tls(?!\s*1\.)|ssl|pki|certificates?|mtls",
            "Authenticate endpoints and protect traffic",
            "TLS termination points and trust stores",
            "PKI and application owners",
            "TLS 1.2 and TLS 1.3 negotiate keys. PKI binds names to public keys. Validate SAN, issuer chain, trust anchor, time and intended use. Mutual TLS also authenticates the client.",
            "tls",
            RFC + "5280",
        ),
        Topic(
            "SNAT",
            "snat|dipp|source nat",
            "Translate outbound sources",
            "Egress gateway",
            "Network security",
            "Rewrite source address and optionally port. Shared pools conserve addresses but require mapping logs.",
            "ip",
            RFC + "3022",
        ),
        Topic(
            "DNAT",
            "dnat|destination nat",
            "Publish a destination mapping",
            "Ingress gateway",
            "Network security",
            "Translate the destination VIP and optionally port before forwarding. Verify return state independently.",
            "ip",
            RFC + "3022",
        ),
    ],
    VPN: [
        Topic(
            "IPsec",
            "ipsec|site.to.site|phase [12]|(?<!based )vpn",
            "Protect traffic between sites",
            "VPN peers across untrusted transit",
            "VPN engineering",
            "IKE establishes security associations (SAs). ESP protects traffic. Check bidirectional selectors, rekey timers and tunnel overhead. An established control SA alone cannot prove payload forwarding.",
            "esp || udp.port == 500 || udp.port == 4500",
            RFC + "4301",
        ),
        Topic(
            "IKEv1",
            "ikev1|ike v1",
            "Negotiate legacy IPsec SAs",
            "VPN gateways",
            "VPN engineering",
            "Phase 1 authenticates peers and establishes the IKE SA. Phase 2 Quick Mode negotiates IPsec SAs. Inventory legacy peers for migration.",
            "udp.port == 500 || udp.port == 4500",
            RFC + "2409",
        ),
        Topic(
            "IKEv2",
            "ikev2|ike v2|ike",
            "Negotiate IKE and Child SAs",
            "VPN gateways",
            "VPN engineering",
            "IKE_SA_INIT negotiates cryptography. IKE_AUTH authenticates peers and usually creates the first CHILD_SA. CREATE_CHILD_SA handles additional SAs or rekey. Phase 1 and Phase 2 are IKEv1 terminology.",
            "udp.port == 500 || udp.port == 4500",
            RFC + "7296",
        ),
        Topic(
            "VTI",
            "vti|route.based vpn",
            "Route over a virtual tunnel interface",
            "VRF or routing table",
            "WAN and VPN teams",
            "The route selects the tunnel. Dynamic routing simplifies many prefixes but requires explicit route controls.",
            "esp || udp.port == 4500",
            RFC + "4301",
        ),
        Topic(
            "Crypto maps",
            "crypto maps?|policy.based vpn",
            "Protect selected flows",
            "Policy on the outside interface",
            "VPN engineering",
            "Policy matches traffic selectors to a peer. Small fixed scopes are straightforward but changes require aligned selectors at both ends.",
            "esp || udp.port == 4500",
            RFC + "4301",
        ),
        Topic(
            "NAT-T",
            "nat.t|nat traversal",
            "Traverse address translation",
            "Between IPsec peers across NAT",
            "VPN and perimeter teams",
            "Detect NAT and carry ESP in UDP, commonly on port 4500. Account for encapsulation overhead and NAT idle timers.",
            "udp.port == 4500",
            RFC + "3948",
        ),
        Topic(
            "DPD",
            "dpd|dead peer detection",
            "Detect stale peers",
            "IKE control plane",
            "VPN engineering",
            "Peer liveness checks allow stale SA cleanup. Aggressive timers can flap over congested paths. Compare retries with data-plane loss.",
            "udp.port == 500 || udp.port == 4500",
            RFC + "3706",
        ),
        Topic(
            "GlobalProtect",
            "globalprotect",
            "Secure remote endpoints",
            "Endpoint, portal and gateway",
            "Endpoint and network security",
            "The portal distributes configuration. The gateway handles tunnel access. Separate authentication and host posture from tunnel routes and DNS.",
            "tls || esp",
            "https://docs.paloaltonetworks.com/globalprotect",
        ),
        Topic(
            "AnyConnect",
            "anyconnect|cisco secure client",
            "Provide remote access",
            "Cisco Secure Client and VPN headend",
            "Remote access team",
            "Check authentication, assigned address, split routes and DNS. Compare TLS and DTLS transport when enabled. Split tunneling changes inspection coverage.",
            "tls || dtls",
            "https://www.cisco.com/c/en/us/products/security/secure-client/index.html",
        ),
    ],
    SASE: [
        Topic(
            "ZIA",
            "zia|zscaler internet access",
            "Enforce internet access policy",
            "Inline cloud proxy",
            "Web security",
            "Steer internet traffic to the proxy. SSL inspection requires endpoint trust and carefully scoped exceptions.",
            "tls",
            "https://help.zscaler.com/zia",
        ),
        Topic(
            "ZPA",
            "zpa|app connectors?|zscaler private access",
            "Grant per-application private access",
            "Client, broker and outbound App Connector",
            "Private access and application teams",
            "Map the synthetic DNS answer to an app segment. Verify connector-side resolution and target reachability. This avoids broad network access but depends on accurate segmentation.",
            "dns || tls",
            "https://help.zscaler.com/zpa",
        ),
        Topic(
            "ZCC",
            "zcc|client connector|posture|sase|zscaler|zero trust",
            "Steer traffic by identity and device posture",
            "Endpoint",
            "Endpoint security",
            "Check enrollment, forwarding profile, posture and bypass order. Distinguish ZIA internet steering from ZPA private application matching.",
            "dns || tls",
            "https://help.zscaler.com/client-connector",
        ),
    ],
    WAN: [
        Topic(
            "AWS",
            "aws(?! network firewall| firewall|.waf| direct connect| transit gateway| tgw)",
            "Connect VPCs and private networks",
            "AWS Region and transit attachments",
            "Cloud network team",
            "Map VPC route tables to transit attachments. Check propagation and appliance mode for centralized inspection.",
            "ip",
            "https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html",
        ),
        Topic(
            "Azure",
            "azure(?! firewall| expressroute| virtual wan| udr)",
            "Connect VNets and private networks",
            "Azure region and hub networks",
            "Cloud network team",
            "Map subnet UDRs to effective next hops and verify return traffic. Virtual WAN hubs centralize transit.",
            "ip",
            "https://learn.microsoft.com/en-us/azure/virtual-wan/virtual-wan-about",
        ),
        Topic(
            "Direct Connect",
            "direct connect|dx",
            "Provide dedicated AWS connectivity",
            "Customer edge to AWS via virtual interfaces",
            "Core WAN",
            "Validate circuit, VLAN, BGP routes and backup path. Private transport does not by itself guarantee payload encryption.",
            "bgp",
            "https://docs.aws.amazon.com/directconnect/latest/UserGuide/Welcome.html",
        ),
        Topic(
            "Transit Gateway",
            "tgw|transit gateway|appliance mode",
            "Connect and inspect VPC traffic",
            "AWS transit hub",
            "Cloud networking and NetSec",
            "Check attachment route table associations and propagation. Appliance mode on the inspection attachment maintains flow affinity at the cost of explicit routing design.",
            "ip",
            "https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html",
        ),
        Topic(
            "ExpressRoute",
            "expressroute|express route",
            "Reach Azure privately",
            "Provider circuit to Microsoft edge",
            "Core WAN",
            "Check redundant peering sessions, advertised prefixes and gateway connections. Plan diverse paths to avoid a shared circuit failure.",
            "bgp",
            "https://learn.microsoft.com/en-us/azure/expressroute/expressroute-introduction",
        ),
        Topic(
            "Virtual WAN",
            "virtual wan|vwan",
            "Centralize branch and cloud transit",
            "Azure managed virtual hubs",
            "Cloud network team",
            "Inspect hub route table association, propagation and routing intent. Managed transit simplifies operations but requires explicit inspection paths.",
            "ip",
            "https://learn.microsoft.com/en-us/azure/virtual-wan/virtual-wan-about",
        ),
        Topic(
            "Azure UDR",
            "udrs?|nva",
            "Steer subnet traffic",
            "Azure subnet route table",
            "Cloud networking",
            "Confirm default route and more-specific effective routes on both sides of the virtual appliance.",
            "ip",
            "https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview",
        ),
        Topic(
            "GCP Interconnect",
            "gcp|(?:cloud )?interconnect",
            "Provide private Google Cloud connectivity",
            "VLAN attachment and Cloud Router",
            "Cloud WAN",
            "Compare Dedicated and Partner Interconnect by capacity and provider ownership. Validate BGP advertisements per attachment and failure domain.",
            "bgp",
            "https://cloud.google.com/network-connectivity/docs/interconnect/concepts/overview",
        ),
        Topic(
            "SD-WAN",
            "sd.wan",
            "Choose overlay paths by service health",
            "Branch and hub edges",
            "WAN operations",
            "Compare loss, latency and jitter thresholds with underlay availability. Steering improves flexibility but can introduce asymmetric inspection.",
            "ip",
            "https://www.cisco.com/site/us/en/learn/topics/networking/what-is-sd-wan.html",
        ),
        Topic(
            "MPLS VRF",
            "mpls|vrfs?",
            "Separate forwarding tables",
            "Provider edge and enterprise routing instances",
            "Core WAN",
            "Route distinguishers make VPN routes unique. Route targets control import and export. Isolation alone does not encrypt traffic.",
            "bgp || mpls",
            RFC + "4364",
        ),
        Topic(
            "Core WAN",
            "core wan|(?<!virtual )(?<!sd-)(?<!core )wan|raci|hybrid cloud",
            "Maintain transport and reachability",
            "Circuits and transit hubs",
            "WAN lead",
            "Suggested RACI: WAN is accountable for circuits, BGP and failover. NetSec is consulted on symmetry. Service owners validate application recovery.",
            "bgp || ip",
            RFC + "4364",
        ),
        Topic(
            "NetSec",
            "netsec|network security|raci",
            "Enforce segmentation and inspection",
            "Trust boundaries",
            "Security lead",
            "NetSec owns policy, NAT and inspection. Consult WAN on route changes. Assign one accountable owner per deliverable and inform service operations.",
            "tcp || udp",
            RFC + "4301",
        ),
    ],
    EDGE: [
        Topic(
            "PAN-OS",
            "palo alto(?: networks)?|pan.os|panos|prisma access",
            "Enforce application-aware policy",
            "Firewall data plane",
            "Firewall operations",
            "Trace zone, App-ID, policy and session end reason. Validate decryption policy separately.",
            "tcp || udp",
            TOPICS[0][2],
        ),
        Topic(
            "Panorama",
            "panorama",
            "Centralize device and policy management",
            "Management plane",
            "Security platform team",
            "Review inherited policy and template scope. Check deployment status on the target firewall.",
            "tls",
            "https://docs.paloaltonetworks.com/panorama",
        ),
        Topic(
            "Gaia",
            "check ?point|gaia|clusterxl",
            "Host gateway routing and inspection",
            "Check Point gateway",
            "Firewall operations",
            "Compare interface routing and ClusterXL state with installed policy.",
            "ip",
            TOPICS[1][2],
        ),
        Topic(
            "SmartConsole",
            "smartconsole|smartcenter",
            "Manage gateway policy",
            "Management client and server",
            "Security administration",
            "Check policy package, revision, install target and installation outcome.",
            "tls",
            TOPICS[1][2],
        ),
        Topic(
            "CloudGuard",
            "cloudguard(?! appsec)|gwlb|dynamic objects?",
            "Inspect cloud traffic",
            "GWLB service chain",
            "Cloud security",
            "Compare inner tuples across Geneve encapsulation and verify effective Dynamic Objects membership.",
            "udp.port == 6081 || ip",
            TOPICS[1][2],
        ),
        Topic(
            "FortiGate",
            "fortinet|fortigate|fortios|fortimanager",
            "Enforce perimeter policy",
            "FortiOS VDOM",
            "Firewall operations",
            "Compare policy ID, NAT and offload state in the correct routing context.",
            "ip",
            TOPICS[2][2],
        ),
        Topic(
            "Juniper SRX",
            r"juniper|srx|junos|rt_flow\w*",
            "Control zone crossings",
            "Junos flow processing",
            "Firewall operations",
            "Correlate RT_FLOW session IDs, zones and policy actions.",
            "ip",
            TOPICS[3][2],
        ),
        Topic(
            "Cisco FTD",
            "cisco ftd|ftd|firepower",
            "Combine stateful access control and intrusion prevention",
            "Secure Firewall Threat Defense sensor",
            "Firewall and IPS operations",
            "Use Firewall Management Center connection events to correlate the access rule, disposition and intrusion event. Verify deployed policy and inspection scope before attributing a denial to Snort.",
            "tcp || udp",
            "https://www.cisco.com/c/en/us/products/security/firewalls/index.html",
        ),
        Topic(
            "AWS Network Firewall",
            "aws (?:network )?firewall",
            "Inspect VPC traffic",
            "Per-AZ firewall endpoints",
            "AWS networking and security",
            "Check stateless action and forwarding to the stateful engine. Compare both route directions, rule order and flow logs. Managed scaling still requires route symmetry.",
            "ip",
            "https://docs.aws.amazon.com/network-firewall/latest/developerguide/what-is-aws-network-firewall.html",
        ),
        Topic(
            "Azure Firewall",
            "azure firewall",
            "Centralize managed network and application filtering",
            "Azure hub or secured virtual hub",
            "Azure networking and security",
            "Check effective routes, DNAT, network and application rule collections. Correlate rule logs with DNS and translated destinations.",
            "ip",
            "https://learn.microsoft.com/en-us/azure/firewall/overview",
        ),
        Topic(
            "AWS WAF",
            "aws.waf|sizerestrictions_body",
            "Protect supported AWS HTTP resources",
            "Web ACL on the protected resource",
            "Application security",
            "Match terminating rule, action and body-size handling to the request ID.",
            "http || tls",
            TOPICS[5][2],
        ),
        Topic(
            "Cloudflare",
            "cloudflare",
            "Filter HTTP requests at the edge",
            "Cloudflare reverse proxy",
            "Edge security",
            "Compare Ray ID and security event action to origin response logs. Scope managed rule exceptions narrowly.",
            "http || tls",
            "https://developers.cloudflare.com/waf/",
        ),
        Topic(
            "CloudGuard AppSec",
            "cloudguard appsec",
            "Evaluate web and API requests",
            "Application security enforcement point",
            "AppSec and API owner",
            "Compare practice, asset and incident verdict. Validate Detect observations with a negative test before Prevent.",
            "http || tls",
            "https://www.checkpoint.com/cloudguard/appsec/",
        ),
        Topic(
            "WAF",
            r"(?<!aws )(?<!aws-)(?<!cloudflare )wafs?|403|owasp|crs",
            "Enforce HTTP request controls",
            "Reverse proxy or application edge",
            "Application security",
            "Confirm which hop issued the response. A policy hit requires a correlated terminating action.",
            "http || tls",
            TOPICS[5][2],
        ),
        Topic(
            "NGFW",
            r"ngfws?|(?<!azure )(?<!aws )(?<!network )firewalls?",
            "Control sessions and applications",
            "Routed or transparent security boundary",
            "Network security",
            "Compare ingress zone, session state, egress route and translated tuple. Encrypted payload visibility depends on the inspection policy.",
            "tcp || udp",
            TOPICS[0][2],
        ),
    ],
    AI: [
        Topic(
            "MCP Host",
            "mcp host",
            "Control consent and orchestration",
            "User-facing application",
            "Host application team",
            "Manage permissions and client lifetimes. Keep separate server contexts isolated.",
            "",
            "https://modelcontextprotocol.io/docs/learn/architecture",
        ),
        Topic(
            "MCP Client",
            "mcp client",
            "Maintain one protocol connection",
            "Inside the host",
            "Integration team",
            "Negotiate capabilities and exchange structured requests with one server.",
            "",
            "https://modelcontextprotocol.io/docs/learn/architecture",
        ),
        Topic(
            "MCP Server",
            "mcp server",
            "Expose bounded tools and resources",
            "Local process or remote service",
            "Tool owner",
            "Validate input and authorize each operation independently of model output.",
            "",
            "https://modelcontextprotocol.io/docs/learn/architecture",
        ),
        Topic(
            "LLM",
            "ai|llms?|large language models?|tokens?|hallucinations?",
            "Generate candidate text and tool requests",
            "Model inference boundary",
            "AI platform owner",
            "A tokenizer maps text into tokens. A language model predicts a distribution over next tokens given context. Plausibility can produce hallucinations. Require field citations and independently validate proposed actions. This offline engine uses deterministic rules.",
            "",
            "https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence",
        ),
        Topic(
            "MCP",
            "mcp(?! host| client| server)|model context protocol",
            "Expose scoped tools and resources",
            "Host -> Client -> Read-Only Server",
            "Integration owner",
            "The host manages permissions. Each client maintains a server connection and negotiates capabilities. Validate tool arguments and treat outputs as untrusted data. Read-only is a server design choice, not a protocol guarantee.",
            "",
            "https://modelcontextprotocol.io/docs/learn/architecture",
        ),
        Topic(
            "DLP",
            "dlp|pci.dss|glba|ffiec|redact(?:ion|ing)?",
            "Reduce data exposure before any LLM boundary",
            "Telemetry ingestion",
            "Data protection and GRC",
            "Apply PCI/GLBA pattern redaction and session-scoped IP pseudonyms before model access. The FFIEC mapping is a design control. Test synthetic canaries for leakage. Hash chaining needs an independent checkpoint to detect truncation.",
            "",
            "src/netsec_mcp/grc_guard.py",
        ),
        Topic(
            "GitOps",
            "gitops|human.in.the.loop|hitl",
            "Separate proposal from execution",
            "Protected review pipeline",
            "Peer reviewer and change approver",
            "Human-in-the-loop review requires independent approval and binds proposed intent, plan digest, rollback reference and approved window. Reject unsigned or changed artifacts. Audit verification alone never grants deployment authority.",
            "",
            "docs/device-changes.md",
        ),
    ],
}

COMPARE = re.compile(
    r"\b(?:compare|comparison|difference(?:s)?|vs|versus|trade.offs?|differ)\b",
    re.IGNORECASE,
)
CONCEPT = re.compile(
    r"^\s*(?:what|where|who|why|how|when|which|explain|describe|define|tell me about|can you explain)\b",
    re.IGNORECASE,
)
FAULT = re.compile(
    r"\b(?:down|blocked|blocking|denied|403s?|reset|rst|timeouts?|timed out|fail(?:s|ed|ing|ures?)?|cannot (?:reach|access|connect)|can't (?:reach|access|connect)|slow|drops?|dropped|outage|unreachable|not working|flapping|packet loss|errors?|broken|disconnected|refused|stuck|not responding|first packet is(?: not|n.t) syn|disruption|unavailable|latency spike|degraded|intermittent|won't connect|no connectivity|doesn't work|issues?)\b",
    re.IGNORECASE,
)
TROUBLESHOOT = re.compile(
    r"\b(?:troubleshoot(?:ing)?|debug|diagnose|investigate|rca|root cause)\b",
    re.IGNORECASE,
)
GREETING = re.compile(
    r"(?:hello|hi|hey|help|who are you|what can you do|what are your capabilities)[\s?!.]*",
    re.IGNORECASE,
)


def identify(text):
    """Order by first mention, including multiple topics in one domain."""
    if "mcp" in text.lower() and COMPARE.search(text):
        text = re.sub(r"(?i)(?<!mcp )\b(host|client|server)\b", r"MCP \1", text)
    hits = []
    for domain, topics in CATALOG.items():
        for topic in topics:
            match = re.search(r"\b(?:" + topic.aliases + r")\b", text, re.IGNORECASE)
            if match:
                hits.append((match.start(), domain, topic))
    ordered = [(d, t) for _, d, t in sorted(hits, key=lambda item: item[0])]
    # Avoid treating a vendor qualifier as a third comparison column.
    names = {t.name for _, t in ordered}
    skip = set()
    if {"ZIA", "ZPA"} <= names and not re.search(
        r"(?i)\b(?:zcc|client connector)\b", text
    ):
        skip.add("ZCC")
    if (
        "Core WAN" in names
        and names.intersection({"SD-WAN", "Virtual WAN"})
        and "core wan" not in text.lower()
    ):
        skip.add("Core WAN")
    return [(d, t) for d, t in ordered if t.name not in skip]


def comparison(topics):
    rows = [
        ("Why (Purpose)", "purpose"),
        ("Where (Placement)", "placement"),
        ("Who (Ownership)", "owner"),
        ("How (Mechanics & CLI)", "mechanics"),
    ]

    def row(values):
        return "| " + " | ".join(x.replace("|", r"\|") for x in values) + " |"

    lines = [
        row(["Dimension", *(t.name for t in topics)]),
        row(["---"] * (1 + len(topics))),
    ]
    for title, field in rows:
        lines.append(row([title, *(getattr(t, field) for t in topics)]))
    lines.append(row(["Read-only CLI", *(f"`{t.command}`" for t in topics)]))
    return "\n".join(lines)


def answer(text):
    if GREETING.fullmatch(text.strip()):
        return {"content": INTRO, "examples": EXAMPLES}
    topics = [t for _, t in identify(text)]
    notes = [
        (note, url)
        for pattern, note, url in TOPICS
        if re.search(r"\b(?:" + pattern + r")\b", text, re.IGNORECASE)
    ]
    if not topics and not notes:
        return {
            "content": "Which platform or traffic path should we focus on? I can explain a concept, investigate a symptom or draft a change.",
            "examples": EXAMPLES,
        }
    refs = [t.reference for t in topics] + [url for _, url in notes]
    result = {}
    if COMPARE.search(text) and len(topics) > 1:
        result["table"] = comparison(topics)
        sections = [
            result["table"],
            "Suggested ownership varies by organization. Packet examples read an existing authorized capture named capture.pcapng. The local audit check verifies chain integrity only.",
        ]
        refs.append(TSHARK)
    else:
        sections = [
            f"{t.name} - {t.purpose}. {t.mechanics}\nPlacement: {t.placement}. Suggested owner: {t.owner}."
            for t in topics
        ]
        if COMPARE.search(text):
            sections.append("Which other technology should I compare with this one?")
    sections.extend(note for note, _ in notes)
    result.update(content="\n\n".join(sections), references=list(dict.fromkeys(refs)))
    return result
