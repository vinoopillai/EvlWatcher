# This project has been discontinued. 
Feel free to take it up again. It [served its purpose](https://github.com/devnulli/EvlWatcher/issues/156) but since I moved on from having anything publicly exposed (or using Windows at all) im getting more and more difficulties testing and fixing the issues. Thank you for all the support and positive feedback.

# _What was EvlWatcher?_

It's basically a fail2ban for windows. Its goals are also mainly what we love about fail2ban:
- *pre-configured*
- *no-initial-fucking-around-with-scripts-or-config-files*
- *install-and-forget*

## About this fork

The original project is discontinued; this fork carries it on as EvlWatcher 3.x. The service still works the same way, and on top of that the 3.x versions add:

- **A new management console** with a clean light look that is the same on every Windows version.
- **Rules you can edit in plain language** ("ban an IP after 5 failed attempts within 2 minutes, for 60 minutes"). Changes take effect right away, without restarting the service or losing current bans.
- **New rules from an event**: paste a failed-login event from Event Viewer, pick the attacker's IP, and EvlWatcher builds and tests the rule for you.
- **Analyzer**: scans this server's event logs for the last 24 hours, 7 or 30 days and reports attackers that slipped through, suspicious security changes (new users or admins, cleared logs, possible break-ins) and server health problems (disk errors, crashes, low disk space). Most attack findings can be fixed with one click.
- **Country filter**: a rule can allow only some countries; addresses registered elsewhere are banned on their first failed attempt. Country data comes from the five internet registries and updates weekly.
- **Logged-in Remote Desktop users are not banned** by the rules that count connections.
- **Ban details**: when and why each address was banned, until when, how many strikes and attempts, with buttons on every row to lift, ban permanently or whitelist.
- **One ban list** for temporary and permanent bans, next to the whitelist, with a search box for addresses, rule names and ban type.
- A **status bar** with the service's latest activity and the age of the country data.

See [NEWS.md](NEWS.md) and the release notes in [Versions/v3](Versions/v3) for the details of each version.

## Download

You can download it [here](https://github.com/vinoopillai/EvlWatcher/raw/master/Versions/v3/EvlWatcher-v3.5.2-setup.exe) ( v3.5.2 - December 2026 ) . The installer is unsigned, so Windows SmartScreen may ask you to confirm before it runs.

Requirements: Windows 8.1 / Server 2012 or later with .NET Framework 4.7.2 (built into Windows 10 1803+, 11 and Server 2019+), with Desktop Experience for the console.

## Also, we love issues!

If anyone needs something or has questions about something, please feel free to open an issue. 
We are especially happy to get issues about log-entry samples we don't react on, or ideas of how we can **support more protocols**. 

# A bit more detailed description of what EvlWatcher does.

## Scenario: there are those bad people out there, hammering your service (RDP and whatnot) with brute force attempts.

- You can see them and their IPs clearly in the Windows Event-Log. 
- You have searched the web and yea, there are plenty of tools, scripts, and all that, to read the event-log and automatically ban the attackers IP.
- *You however, are lazy.* You need something like fail2ban, with a preconfigured set of rules to just RUN right away and it works. 
- But then, it still needs enough flexibility for you to completely configure it, should you wish to do so.

## EvlWatcher does that. It scans the Windows-Event-Log, and reacts. 

It works by installing a service that scans the event log for unsuccessful login attempts. When one of its rules are violated (e.g. trying to log in without correct credentials, more than 5 times in 2 minutes), it will place that poor bastard into a generic firewall rule, and thereby ban the attacker for 2 hours.

Also, when someone is repeatedly trying, there is a permanent ban list for that, where people defaultly land on when they've had three strikes.

You can, of course, adjust the rules to your liking. They are basically a consisting of an _event source_, and a _Regex_ to extract an IP, its pretty simple.

# Installation

Run the setup executable. It is not required that you remove previous versions of EvlWatcher, the installer will take care of that.

## Silent installation

By the way, when you run the setup executable with the /S parameter, it will install silently (e.g. no UI). This can be used for remote or mass roll-outs of EvlWatcher, i.e via group policy.

## After you have installed EvlWatcher

You now have 2 things installed, 
 - a Windows Service that will immediately start running (called EvlWatcher) with its default configuration file
 - a management Console (in the binary directory)

## The Service

You can see it in your Services as "EvlWatcher". It is set to local system and auto start - meaning it cannot communicate over the network and will always run.

The service makes a firewall rule called EvlWatcher. And updates it every 30 seconds (you can change that in the console's Settings tab), based on your event log. Simple as that.
Just one thing: Its normal when the rule is disabled. When there are no IPs banned, its automatically disabled. Dont worry, EvlWatcher will enable it as soon as there is the first ban victim.

## The Configuration

You can see it as config.xml in the binary directory. 
It's made to cover all sorts of brute force attacks out of the box, but can also be expanded. Just take a look inside, if you want.

## The Console (EvlWatcherConsole.exe).

You can use the console to see how your service is doing.
The console can be found in the start menu, or in the installation folder. 

The service keeps running, no matter if you have the console open or closed.. 

There are several tabs in the console.

The status bar at the bottom shows whether the service is running, what it did last, and how old the IP country data is.

*The screenshots below use sample data.*

### Bans & Whitelist Tab

Shows every banned address in one list. Temporary bans are lifted automatically when the rule's lock time runs out; permanent bans never are and are stored in config.xml. For each address you see when it was banned, until when, how many strikes and failed attempts it has and which rule banned it. The buttons on each row lift or remove the ban, make a temporary ban permanent, or whitelist the address.

The whitelist sits next to it: matching addresses are never banned, and wildcards like `192.168.*` are allowed. The search box filters both lists by address, rule name or ban type (try "perm").

![Bans & Whitelist tab](docs/screenshots/bans-and-whitelist.png)

### Live Tab

Shows you what the service is doing and what it is currently thinking about. Pick how much detail you want with Verbosity.

![Live tab](docs/screenshots/live.png)

### Rules Tab

Shows every rule the service knows, whether it is on or off, and lets you switch rules on and off and change how many failed attempts lead to a ban and for how long, when a ban becomes permanent, which countries are allowed, and whether addresses that logged on over Remote Desktop are left alone. Changes take effect right away: the service reloads its rules without losing current bans.

To ban something new, click **New rule from an event**. In Event Viewer open the failed-login event, go to Details, XML View, copy it and paste it in. The wizard shows the IP addresses it found, you pick the attacker's, and it builds a rule and tests it against your event before you can save.

![Rules tab](docs/screenshots/rules.png)

### Analyzer Tab

Choose the last 24 hours, 7 days or 30 days and click **Scan**. The analyzer reads this server's event logs and lists what it found, most serious first:

- **Attacks**: addresses that kept trying but aren't banned (for example because they tried too slowly for a rule), and Remote Desktop connection floods. You can ban them, one by one or all at once, or widen a rule's window so slow attacks are caught next time.
- **Security changes**: possible break-ins (a logon right after many failed attempts), cleared logs, new services, users, admins and scheduled tasks, locked-out accounts.
- **Server health**: disk and file system errors, crashes and unexpected restarts, low memory or disk space, a full Security log, failed Windows updates.

Nothing is changed until you click a button and confirm.

![Analyzer tab](docs/screenshots/analyzer.png)

### Settings Tab

The service's log level, how many log entries the Live tab keeps, and how often the event logs are checked. The **Country data** card shows the IP country data used by rules that only allow some countries, and lets you update it now or switch the weekly update off.

![Settings tab](docs/screenshots/settings.png)

### Advanced Tab (Rule Tester)

When you find something you want automatically banned, you can use this tab to help you compose a rule for it. You copy your Windows Event-Log XML here and try to find a Regex for it. When you hit the "test button", and an IP can be extracted, you've found a new rule.

Once you did that, you can either build a new ban task in your config, or post an issue here, so we add it to the config globally. The **New rule from an event** wizard on the Rules tab does most of this for you.

*Note: When you copy past regex into a xml, you must escape brackets with `&lt;` and `&gt;`*

![Advanced tab](docs/screenshots/advanced.png)

# Community

## If you want to support EvlWatcher practically
- Please feel free to contribute
- We always need good devs and testers to support us.
- Please, if you have an MSSQL Server or FTP or whatever open to the webs, help up to also cover that with EvlWatcher, by providing us Events.

[![Gitter](https://badges.gitter.im/EvlWatcher/community.svg)](https://gitter.im/EvlWatcher/community?utm_source=badge&utm_medium=badge&utm_campaign=pr-badge)

## If you want to support EvlWatcher monetarily

EvlWatcher doesnt have a lot of expenses, except the initial cost of code-signing, which were already covered by donations,
and about 25€ / year for keeping up the certificate. Therefore, we don't really need much monetary support. 

But if you want to say thanks, I would be happy if you would buy me a coffee or a beer here:

<a href='https://ko-fi.com/F2F02MKY9' target='_blank'><img height='36' style='border:0px;height:36px;' src='https://cdn.ko-fi.com/cdn/kofi2.png?v=2' border='0' alt='Buy Me a Coffee at ko-fi.com' /></a>

Or you could just donate to your favorite charity.

Apart from that, EvlWatcher is, and will always be, completely free.

Cya..

Mike
