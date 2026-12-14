# Find and manage your home network

You can start without knowing the brand, model or address of your router. Use a computer on your own home Wi-Fi or wired network. Avoid changing the network if you rely on it for a remote session.

## Follow the guide

1. Close a running NetScope session with Ctrl+C. Open **NetScope Home Network** from Start or Applications. In a portable folder use **Home Network.cmd** on Windows or `./netscope --home --open` on Linux.
2. Open **Router setup**. With multiple connections, select the home Wi-Fi or Ethernet entry on the device page first. Choose **I’m not sure** and **Show me how**.
3. The router is usually the box that provides Wi-Fi. If it connects to a separate modem, look at the Wi-Fi box. Look for a brand or provider on the label. Do not share a photo of the label or any passwords, serial numbers or private addresses.
4. Look in the provider's official app under **Wi-Fi**, **Devices**, **Clients** or **Profiles**. You can also use **Open router settings** on the trusted home network. This opens the local HTTPS settings page in a new tab. If it is unavailable or shows a certificate warning, use the official app. Do not bypass warnings.
5. Match a device by its **hardware address** in Details. Phones can randomize this address per network. Turn on **Known device** to clear its pending review. Turn on **Keep connected** for your work equipment, cameras, smart home hubs and any device you must keep online. Device labels are local. These choices do not whitelist malware.

![Example of the local router setup dialog](Router-setup.png)

## What happens automatically

Home Network and Protection check the existing gateway and local neighbor records every 30 seconds while **Device watch** is on. A paired router can supply additional records. The navigation badge, bell and **Needs review** filter surface unfamiliar devices. Turn the switch off to stop scheduled checks. **Refresh devices** still works manually. The setup wizard and passive inventory do not scan addresses or try passwords.

**Seen here** means this computer's network cache includes an address. The device may already be offline. A DHCP lease can also outlive a connection. A device that never exchanges traffic with this computer might not appear until you pair a router. Records cover the selected private IPv4 subnet. Separate guest networks, other VLANs, IPv6-only networks and some VPNs are outside this view.

NetScope does not automatically cut off a new device. An unfamiliar name could belong to a phone using a private address, a mesh node, or a safety device. The host firewall can automatically limit matching threats on this computer. It does not control every device using your internet connection.

## Router compatibility

| Router or network | What NetScope can do | What you need |
| --- | --- | --- |
| Compatible FRITZ!Box | Read device records. Pause and resume internet for an eligible, confirmed client. | A local account with app access, HTTPS TR-064 on port 49443, current Hosts fields and HostFilter support. Older versions may offer inventory only. |
| OpenWrt | Read the router's IPv4 DHCP leases. | LuCI with HTTPS ubus and permission for `luci-rpc.getDHCPLeases`. Use a restricted account. |
| UniFi OS gateway | Show connected wired and wireless clients. | The local Network integration API on the gateway and a read-only key scoped to a single site. Separate cloud consoles and multi-site lists are unsupported. |
| eero, Google / Nest Wifi, TP-Link / Deco, NETGEAR / Orbi, ASUS | Find the relevant app and device controls through brand-specific instructions. | Your router’s app or trusted local settings. Features vary by model, firmware and subscription. |
| Provider equipment and other models | Identify the router, display available local records and open the settings page or provider instructions. | Sign in through the official app. A modem with no routing features usually has no device list. |

The direct integrations were tested with local simulations of the documented protocols. Compatibility with your firmware requires checking on your equipment. A router inventory does not show conversations between other clients. To monitor a whole network you need a supported gateway sensor, authorized IDS logs or a monitor on each computer. For network-wide schedules or group controls, use the router's own family profiles where available.

## Pair and unpair

Use direct pairing only if the brand and local network match. In **Router setup**, choose the supported router and follow **Connect**. Set or unlock your local parent PIN. The router sign-in is separate from this PIN and may differ from your Wi-Fi password. Enter it only in your private local NetScope dashboard. Use minimal account permissions. No port forwarding, remote management, DNS change or router restart is needed.

The app connects only to the selected on-link gateway using HTTPS. It verifies the device certificate. A self-signed appliance may require the exact exported public certificate from a trusted source. Use **Router uses its own certificate** only if you have independently verified that file. Never supply a private key. Otherwise use the vendor's own app.

The program keeps credentials or session tokens in memory for the current connection. It does not save them in the profile. **Lock controls** requires the PIN again. **End pairing** drops the connection. A network change or failed session can also end pairing. Local labels remain. Use **Refresh devices** after changing networks if watch is off.

## If a device needs its internet back

1. Open **Home network → Paused**. Verify the hardware address and select **Resume**. The router may take a moment. Refresh before retrying.
2. If no resume button is available, use the router's app. NetScope only offers to release pauses it recorded and confirmed for the same eligible device. It leaves other router profiles alone.
3. Check for schedules or separate browser rules if access remains restricted. **Ending pairing, stopping NetScope or removing the app does not reverse router settings.**

NetScope checks the selected gateway, client identity and access state again before a pause. It excludes the current computer, router, protected devices, conflicting records and clients it detects this computer using. These checks cannot recognize every dependency. Never pause network infrastructure or a device whose purpose is unclear.

## Protocol references

[FRITZ! TR-064 first steps](https://fritz.support/resources/TR-064_First_Steps.pdf) · [Hosts](https://fritz.support/resources/TR-064_Hosts.pdf) · [Host filter](https://fritz.support/resources/TR-064_Host_Filter.pdf) · [OpenWrt LuCI RPC methods](https://github.com/openwrt/luci/blob/master/libs/rpcd-mod-luci/src/luci.c) · [UniFi Network client inventory](https://developer.ui.com/network/v11.1.61/getconnectedclientoverviewpage)

