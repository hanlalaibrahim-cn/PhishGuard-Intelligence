"""Passive detection of local and commonly abused tunnel infrastructure."""
from __future__ import annotations
import ipaddress
from urllib.parse import urlsplit, parse_qs

TUNNEL_SUFFIXES = {
    'trycloudflare.com':'Cloudflare Tunnel', 'workers.dev':'Cloudflare Workers',
    'ngrok.io':'ngrok', 'ngrok-free.app':'ngrok', 'ngrok.app':'ngrok',
    'loca.lt':'LocalTunnel', 'localtunnel.me':'LocalTunnel', 'localhost.run':'localhost.run',
    'serveo.net':'Serveo', 'pinggy.io':'Pinggy', 'tunnelmole.net':'Tunnelmole',
    'zrok.io':'zrok', 'bore.pub':'bore', 'lhr.life':'localtunnel'
}
LOCAL_NAMES = {'localhost','localhost.localdomain'}

def analyze_infrastructure(url: str, hostname: str) -> dict:
    p=urlsplit(url); host=(hostname or '').lower().rstrip('.'); evidence=[]
    ip=None
    try: ip=ipaddress.ip_address(host)
    except ValueError: pass
    local_kind=None
    if host in LOCAL_NAMES or host.endswith('.localhost'):
        local_kind='localhost'
    elif ip is not None and ip.is_loopback:
        local_kind='loopback_ip'
    elif ip is not None and (ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_unspecified):
        local_kind='private_or_non_global_ip'
    elif host.endswith('.local'):
        local_kind='local_network_hostname'
    if local_kind:
        evidence.append({'code':'local_or_private_host','detail':f'Target uses {local_kind} addressing. This can indicate a local phishing test or internal-host target; it is not proof of maliciousness.','points':35,'severity':'high','host_type':local_kind})
    tunnel_provider=next((provider for suffix,provider in TUNNEL_SUFFIXES.items() if host==suffix or host.endswith('.'+suffix)),None)
    if tunnel_provider:
        evidence.append({'code':'public_tunnel_infrastructure','detail':f'Hostname uses infrastructure associated with {tunnel_provider}. Tunnels are dual-use; combine with page, brand and campaign evidence.','points':12,'severity':'medium','provider':tunnel_provider})
    path=(p.path or '').lower(); query=parse_qs(p.query,keep_blank_values=True)
    # Weak URL-level campaign markers. These are not sufficient to identify GoPhish.
    gophish_markers=[]
    if 'rid' in query: gophish_markers.append('rid query parameter')
    if path.rstrip('/') in {'/track','/tracking','/unsubscribe','/report'}: gophish_markers.append(path)
    tool_markers=[tool for tool in ('gophish','zphisher','evilginx','king-phisher') if tool in host or tool in path]
    if tool_markers:
        evidence.append({'code':'phishing_tool_name_marker','detail':'Hostname or path contains a known phishing-tool name. This may be a decoy or documentation; confirm with other evidence.','points':18,'severity':'medium','markers':tool_markers})
    if gophish_markers:
        evidence.append({'code':'phishing_campaign_tracking_pattern','detail':'URL contains tracking or campaign-style markers sometimes seen in phishing simulation/campaign platforms; this is not unique to GoPhish.','points':5,'severity':'low','markers':gophish_markers})
    return {'local_or_private_target':bool(local_kind),'local_target_type':local_kind,
            'tunnel_infrastructure':bool(tunnel_provider),'tunnel_provider':tunnel_provider,
            'campaign_tracking_markers':gophish_markers,'evidence':evidence,
            'limitations':['Tunnel providers are dual-use and are not malicious by themselves.','GoPhish/Zphisher cannot be reliably identified from a URL alone; inspect authorized HTTP responses, headers and supplied HTML for corroborating artifacts.','No submitted URL is contacted by this engine.']}
