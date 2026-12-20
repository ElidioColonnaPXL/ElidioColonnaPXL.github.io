---
layout: post
title: "Inside PentaSOC: A Raspberry Pi SOC Built for Exploit-to-Detection Research"
description: "The architecture of PentaSOC, a full-stack SOC at home: four Raspberry Pi 5 nodes, a Proxmox target lab, Wazuh, MISP, Prometheus and Grafana, and the workflow behind every future Attack-to-Alert report."
card_description: "A full SOC on four Raspberry Pis and a mini PC: attacker, targets, SIEM, threat intel, monitoring and backups. This is the lab behind every Attack-to-Alert report to come."
date: 2026-12-20 00:00:00 +0100
category: "Lab architecture"
tags: [SOC, Homelab, Wazuh, Raspberry Pi, Detection Engineering]
permalink: /articles/inside-pentasoc/
thumbnail: /assets/images/inside-pentasoc/inside-pentasoc-emblem-cover.webp
thumbnail_alt: 'A green pentagon network with five node icons (Wi-Fi, eye, magnifier, server, monitor) around the red Raspberry Pi logo'
---

## Intro

PentaSOC is a complete Security Operations Center that runs at home. It has an attacker, vulnerable targets, a SIEM that collects every log, a threat-intelligence platform, an investigation workstation, health monitoring and backups, all on four Raspberry Pi 5 boards, one mini PC and a few laptops.

I built it for one job: take a new exploit, run it against a real target and turn what it leaves behind into a detection rule that is proven to work. Every future **Attack-to-Alert** report on this blog starts here. This article describes the lab once, so those reports can get straight to the attack.

<figure class="article-figure">
  <a href="{{ '/assets/images/inside-pentasoc/01-soc-stack.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the SOC capability map at full size">
    <img src="{{ '/assets/images/inside-pentasoc/01-soc-stack.png' | relative_url }}" alt="SOC functions mapped to PentaSOC. Offense: attack on Penta-Station, targets on Pentasploit. Detection: Wazuh agents on all hosts, Wazuh SIEM on Penta-Wazuh, MISP threat intel on a ThinkPad T480, investigation on Penta-Analyst. Operations: Prometheus, Alertmanager and Grafana on Penta-Monitor, backups on Penta-Vault, Tailscale remote access on Penta-Sensor." width="2400" height="1455" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 1 — Each SOC function, the tools behind it and the machine it runs on. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## The lab at a glance

The name comes from the five roles in the design: a SIEM node, a monitoring node, a storage node, a network and remote-access node, and a target host. Around them sit the analyst seats: an attack laptop, an investigation workstation and a MISP server.

| Node | Hardware | Role | Main services |
| --- | --- | --- | --- |
| **Penta-Wazuh** | Raspberry Pi 5, 16 GB, 500 GB NVMe | SIEM | Wazuh manager, indexer and dashboard |
| **Penta-Monitor** | Raspberry Pi 5, 8 GB, 256 GB NVMe | Monitoring | Prometheus, Alertmanager, Grafana, rack touchscreen |
| **Penta-Vault** | Raspberry Pi 5, 4 GB, 2 TB NVMe | Storage and backups | Nextcloud, Restic repositories, Proxmox backups |
| **Penta-Sensor** | Raspberry Pi 5, 8 GB, 256 GB NVMe | Sensor and remote entry | Tailscale subnet router |
| **Pentasploit** | HP EliteDesk 800 G6 Mini, i7-10700, 16 GB | Target host | Proxmox VE, lab gateway VM, targets |
| **Penta-Station** | Ryzen AI 9 HX 370, 64 GB | Attack and admin | Parrot Security VM, testing tools |
| **Penta-Analyst** | Debian workstation | Investigation | Windows 11 VM, Wazuh and Grafana |
| **ThinkPad T480** | 16 GB, 256 GB SSD | Threat intelligence | MISP |

The four Pis run Ubuntu 24.04 ARM64 from NVMe and take power and network from a single PoE+ switch, so the SOC core is four cables and one plug.

<figure class="article-figure">
  <a href="{{ '/assets/images/inside-pentasoc/02-rack.webp' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the rack photo at full size">
    <img src="{{ '/assets/images/inside-pentasoc/02-rack.webp' | relative_url }}" alt="A small 10-inch rack with a blanking panel, a mini PC shelf, four Raspberry Pi 5 boards in a row, a NETGEAR PoE+ switch, a TP-Link 8-port switch, a 12-port patch panel and a wide touchscreen showing four green UP tiles with CPU temperatures." width="2400" height="1500" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 2 — The rack, top to bottom. Device labels are blurred. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## Architecture and network

Everything hangs off one 8-port gigabit switch and splits into three zones.

- **SOC core.** The four Pis behind the PoE+ switch. These are always on and never targeted.
- **Target lab.** Pentasploit runs Proxmox VE with a **lab gateway / firewall VM** in front of an isolated target network. Ingress into the lab is selective, and the only thing targets send out is their Wazuh agent traffic. An exploit that works can't reach the rest of the house.
- **Analyst seats.** Penta-Station attacks and administers, Penta-Analyst investigates and the ThinkPad runs MISP.

Remote access goes through **Tailscale**. Penta-Sensor is the subnet router, so Penta-Station can reach the management hosts from anywhere without opening a single port on the home router.

<figure class="article-figure">
  <a href="{{ '/assets/images/inside-pentasoc/03-network.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the network diagram at full size">
    <img src="{{ '/assets/images/inside-pentasoc/03-network.png' | relative_url }}" alt="Network diagram. Internet to home router to an 8-port main switch. The main switch feeds three zones: the SOC core with a PoE+ switch and four Raspberry Pi 5 nodes (Penta-Wazuh, Penta-Monitor, Penta-Sensor, Penta-Vault); the isolated target lab on Pentasploit with a lab gateway VM in front of three Linux targets and an Active Directory domain with a domain controller and three clients; and the analyst seats (ThinkPad T480 with MISP, Penta-Analyst, Penta-Station). Penta-Station sends attack traffic to the lab gateway and reaches Penta-Sensor over a Tailscale tunnel when away." width="2400" height="1590" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 3 — Physical layout and network zones. Attack traffic only enters the target lab through its gateway VM. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

The target lab currently holds seven systems: three Linux web targets (an Nginx web server, a Node.js application and the Disney API, my own Spring Boot application) and a small **Active Directory** domain with a Windows Server domain controller and three domain-joined Windows clients. Each one is a Proxmox guest with a Wazuh agent.

## Node by node

**Penta-Wazuh** gets the biggest Pi and a node to itself. Indexing is the heaviest job in the lab, and a SIEM that slows down during a test loses the very events the test is about. Manager, indexer and dashboard run together on 16 GB of RAM and 500 GB of NVMe.

**Penta-Monitor** runs Prometheus, Alertmanager and Grafana, and drives the 1280 × 400 touchscreen in the rack. It is deliberately separate from the SIEM so that one can report on the other: if Wazuh stops, Grafana says so, and if the monitor misbehaves, its Wazuh agent says so.

**Penta-Vault** holds the 2 TB disk. It runs Nextcloud, keeps the Restic repositories for the SOC nodes, stores Proxmox backups of the targets and archives Wazuh logs and indices.

**Penta-Sensor** is the entry point and the future network sensor. Today it runs the Tailscale subnet router, Node Exporter and a Wazuh agent. Suricata comes next.

**Pentasploit** is the only x86 machine in the rack and the only one switched on just for tests. Proxmox gives each target its own guest that can be cloned, snapshotted and reset without touching the rest of the lab.

**Penta-Analyst** and the **ThinkPad T480** are the blue-team seats. MISP collects IOC feeds and pushes them into Wazuh, so alerts arrive enriched and threat hunting can start from known-bad indicators instead of a blank search bar.

## Log pipeline

Four kinds of data move through the lab, and each has its own destination.

1. **Security logs** flow from Wazuh agents on every target, every Pi, Penta-Analyst and the Nextcloud audit log to the Wazuh manager. Custom decoders parse application logs before rules run.
2. **Threat intel** flows from MISP into Wazuh as IOC enrichment.
3. **Metrics** flow from Node Exporter on every host, the Proxmox host exporter and the Wazuh exporter into Prometheus, then out to Grafana and Alertmanager.
4. **Backups** flow to Penta-Vault: Restic for node configuration, Proxmox backups for targets and an archive of Wazuh logs and indices.

<figure class="article-figure">
  <a href="{{ '/assets/images/inside-pentasoc/04-data-flows.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the data-flow diagram at full size">
    <img src="{{ '/assets/images/inside-pentasoc/04-data-flows.png' | relative_url }}" alt="Data-flow diagram. Target VMs, SOC Pis, Penta-Analyst and Nextcloud send security logs to Penta-Wazuh; MISP sends IOCs to Penta-Wazuh. SOC Pis, the Pentasploit host and the Wazuh exporter send metrics to Penta-Monitor. Targets, SOC Pis and the Proxmox host send backups to Penta-Vault. Outputs are the Wazuh dashboard, Grafana dashboards, the rack touchscreen and restores." width="2400" height="1350" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 4 — The four data flows. Monitoring and the SIEM watch each other: Wazuh exports metrics to Prometheus, and the monitor node runs a Wazuh agent. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## The target factory

A lab for new CVEs lives or dies by how fast a fresh target can be built. Pentasploit has one Proxmox template with the Wazuh agent already in it. A new target is a clone of that template plus the vulnerable version of the software. It enrolls in Wazuh automatically, and I confirm its logs arrive *before* anything is attacked.

Then I take a snapshot. Every test run is exploit, collect evidence and roll back, so each attempt starts from the same clean state and the same quiet baseline for false-positive checks.

<figure class="article-figure">
  <a href="{{ '/assets/images/inside-pentasoc/05-target-factory.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the target factory diagram at full size">
    <img src="{{ '/assets/images/inside-pentasoc/05-target-factory.png' | relative_url }}" alt="Five steps: Template (Proxmox template with Wazuh agent baked in), Clone, Install the vulnerable version, Enroll (logs reach Wazuh), Snapshot. From the snapshot a loop repeats per test run: Exploit, Collect evidence, Roll back." width="2400" height="975" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 5 — From template to test run. The loop at the bottom is what makes repeatable tests cheap. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## Detection engineering

Detections are built from evidence, not from assumptions. The workflow has eight steps in three phases, and every Attack-to-Alert report will walk through them in order.

<figure class="article-figure">
  <a href="{{ '/assets/images/inside-pentasoc/06-workflow.png' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the workflow diagram at full size">
    <img src="{{ '/assets/images/inside-pentasoc/06-workflow.png' | relative_url }}" alt="Eight steps grouped into Attack (new exploit, build target, connect SIEM, exploit), Alert (analyse logs, write rules, test rules) and Report. A dashed arrow loops from Test rules back to Exploit for tuning." width="2400" height="795" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 6 — The workflow every Attack-to-Alert report follows. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

The Disney API is the first target to go the whole way. Custom decoders and rules turn its Spring Boot access log into alerts for failed logins, forbidden and rejected requests, new user registrations and brute force. The dashboard below is built only from those custom rules.

<figure class="article-figure">
  <a href="{{ '/assets/images/inside-pentasoc/07-wazuh-dashboard.webp' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the Wazuh dashboard at full size">
    <img src="{{ '/assets/images/inside-pentasoc/07-wazuh-dashboard.webp' | relative_url }}" alt="Wazuh dashboard for the Disney API with tiles for 43 requests, 14 successful, 21 failed logins, 2 forbidden, 4 other 4xx and 2 brute-force alerts, a stacked bar chart of requests by HTTP status, a donut of HTTP methods, and tables of endpoints, source IPs and the custom Wazuh rules that fired." width="2560" height="1162" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 7 — Custom decoders and rules turn the Disney API access log into alerts and a per-app dashboard. Source addresses are covered. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## Monitoring the monitor

A SOC that doesn't know it is broken produces silence that looks like safety. Grafana shows whether every node is up, CPU, memory, disk, temperature and uptime, every target and its Wazuh agent state, Proxmox storage and NVMe wear, every Wazuh service and the age of the last backup. Alertmanager raises an alert when any of these goes wrong. A compact version runs on the rack touchscreen.

<figure class="article-figure">
  <a href="{{ '/assets/images/inside-pentasoc/08-grafana-dashboard.webp' | relative_url }}" target="_blank" rel="noopener" aria-label="Open the Grafana dashboard at full size">
    <img src="{{ '/assets/images/inside-pentasoc/08-grafana-dashboard.webp' | relative_url }}" alt="Grafana dashboard with UP tiles for Monitor, Wazuh, Vault, Sensor and Pentasploit, zero active alerts, a node table with CPU, memory, disk, temperature and uptime, a targets table, target CPU and memory graphs, Proxmox storage and NVMe health, trend graphs for CPU, memory, temperature, network and fan speed, and OK tiles for every Wazuh service and backup." width="2168" height="1912" loading="lazy" decoding="async">
  </a>
  <figcaption>Figure 8 — The Grafana lab-health dashboard: nodes, targets, storage health, trends, Wazuh services and backup age on one screen. <span class="figure-enlarge">Click the image to view full size ↗</span></figcaption>
</figure>

## What runs today and what comes next

| Part | Status |
| --- | --- |
| Wazuh SIEM with agents on the Pis, workstations and targets | Running |
| MISP threat intelligence feeding Wazuh | Running |
| Prometheus, Grafana, Alertmanager and the rack touchscreen | Running |
| Daily backups of SOC nodes and targets to Penta-Vault | Running |
| Proxmox template that enrolls new targets in Wazuh | Running |
| Linux web targets and the Active Directory domain | Running |
| Suricata network detection on Penta-Sensor | Planned |
| Memory and storage upgrade for Pentasploit | Planned |
| First published Attack-to-Alert report | Next |

## Conclusion

PentaSOC is a working SOC in miniature. It has an attacker, isolated targets, a SIEM, threat intelligence, monitoring and backups, and every part has one clear job. Because each target ships its logs before it is ever attacked, every exploit run here leaves evidence, and every detection written here can be tested against the real attack and against normal use.

From now on, the Attack-to-Alert reports on this blog will take a recent vulnerability through this lab, from the first request to the final alert, and publish the rule together with its limits.

For research or lab work on new CVEs, contact **[Pentasoc@Proton.me](mailto:Pentasoc@Proton.me)**.

The lab's design and status are also on GitHub: [ElidioColonnaPXL/PentaSOC](https://github.com/ElidioColonnaPXL/PentaSOC).
