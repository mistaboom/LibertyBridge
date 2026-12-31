"""Editable model text for personal internet access. See docs/agreement.md."""

MONITORING_NOTICE = """Traffic monitoring and review
While monitoring is on, LibertyBridge counts internet uploads and downloads, including before sign-in. It uses network addresses, visible connection information and DNS responses to estimate services and sites. It does not decrypt connections or save packet contents. I can ask an administrator to review a device match or an estimate.

My dashboard may show estimated domain usage for this patrol and billing cycle. Administrators can see vessel totals, device conflicts and alerts about substantial transfers associated with domains on the vessel’s alert lists, including any enabled adult, gambling, piracy, VPN or proxy lists. Alerts may include the domain, time, download size, local address and a linked device and account. Administrators may add review notes. A match may come from background activity and cannot establish what anyone viewed.

The live system keeps policy alerts for up to 30 days and device conflict warnings for up to seven days. Both clear when the patrol closes. Detailed personal site totals clear at the next billing reset or patrol closure. Billing and identity records can outlast a patrol. Restricted backups and patrol archives can retain signed agreements, usage and broad service categories under local retention rules."""


def with_notice(body):
    """Prepare an editable draft while retaining the site's published text."""
    if MONITORING_NOTICE in body:
        return body
    # Replace only a complete, unedited previous notice in the administrator's draft.
    previous = MONITORING_NOTICE.replace(
        "adult, gambling, piracy, VPN or proxy lists", "adult or gambling lists"
    )
    original = previous.replace(
        "domains on the vessel’s alert lists, including any enabled adult or gambling lists",
        "listed adult or gambling domains",
    ).replace(" Administrators may add review notes.", "")
    for notice in (previous, original):
        if notice in body:
            return body.replace(notice, MONITORING_NOTICE, 1)
    return body.rstrip() + "\n\n" + MONITORING_NOTICE


DEFAULT_TERMS = f"""Purpose and equipment
I request personal internet access on the cutter’s morale network. I will connect only personal devices. Coast Guard-owned equipment is prohibited. This agreement gives me no authority to access government systems.

Account security
I will use only my own account, keep my password private and secure my devices. I will not share access, create duplicate accounts, defeat limits or interfere with the network or other users. I will report a lost device, suspected compromise or suspicious activity promptly to the network administrator and change any exposed password.

Acceptable use
I will not use this network for pornography, gambling, harassment, piracy or unlawful activity. I will respect other users’ privacy. These rules apply to my use of the connection, including encrypted traffic.

Information protection
I will follow operational security requirements. I will not use this network to handle classified or controlled government information or disclose sensitive personal information, ship movements or protected operational details.

Shared allowance
Internet uploads and downloads on all my devices draw from one allowance. Local services are unmetered. Unused data expires at the provider’s reset time. I will limit unnecessary background transfers.

Records and accountability
I understand that administrators verify my identity in person and keep my name, username, signed agreements, approval history, device registrations and usage totals to manage access. If enabled, estimated data use by service may appear on my dashboard and in restricted patrol archives. Connections that cannot be identified still count toward my allowance. I can decline to sign and continue using local services without a LibertyBridge internet account.

{MONITORING_NOTICE}

Acknowledgment
I have read and understand these terms. I accept responsibility for activity under my account. Violations may result in suspension or loss of internet access. My signature records my agreement to this version."""
