# SOC Analyzer

🌎 **English** · [Español](README.es.md)

I analyze authentication and file-access logs, detect patterns of potentially malicious activity, map them to MITRE ATT&CK, enrich them with threat intelligence and generate an incident report in PDF.

I built it so it can be used without programming knowledge: everything is driven from a menu, and the application tells you what to do at each step.

**Version 0.20.2**

> **Language note.** This README is available in English and Spanish. The application itself (menus, generated report, source comments, CHANGELOG) is written in Spanish. The menu structure and output files are documented below in English so you can use the tool without reading Spanish.

## What it produces

You can see the output without running anything:

| File | What it is |
|---|---|
| [`ejemplos/informe_incidente.pdf`](ejemplos/informe_incidente.pdf) | The post-mortem incident report, built from the sample dataset (in Spanish) |
| [`ejemplos/R1_fuerza_bruta.yaral`](ejemplos/R1_fuerza_bruta.yaral) | The detection rule translated to YARA-L, ready to load into Google SecOps |

Both are generated with option **A** of the menu. The data is synthetic: NovaBank Corp does not exist and the accounts are made up.

---

## How to run the application

### Requirements

**Python 3.7 or later. Nothing else.**

It comes preinstalled on macOS and most Linux distributions. On Windows you install it in one step from [python.org](https://www.python.org/downloads/), ticking **Add Python to PATH**.

| System | Check | Run |
|---|---|---|
| **Windows** | `python --version` | `python soc.py` |
| **macOS** | `python3 --version` | `python3 soc.py` |
| **Linux** | `python3 --version` | `python3 soc.py` |

### Dependencies

**None.** There is no need to run `pip install` or create virtual environments. Clone the folder and run it.

```bash
git clone https://github.com/Ank1nskywalker/Tools.git
cd Tools/soc-analyzer
python3 soc.py
```

Two optional components extend what the application can do. If they are missing, nothing breaks:

| Optional | What for | If you do not have it |
|---|---|---|
| A Chromium-based browser, or `wkhtmltopdf` | Convert the report to PDF | The report stays in HTML, ready to print to PDF from your browser |
| [Ollama](https://ollama.com) with a local model | Write the paragraph addressed to management in prose | The report is complete, just without that paragraph |

### API keys

**All five are optional and the application works without any of them.** Without keys, analysis and report are produced anyway; what is missing is the external context about source addresses.

| Key | What it provides | Where to get it |
|---|---|---|
| `ABUSEIPDB_KEY` | Reputation: how many operators reported the address | `abuseipdb.com` → Account → API |
| `IPINFO_TOKEN` | Geolocation, organization and autonomous system | `ipinfo.io/signup` |
| `CRIMINALIP_KEY` | Characterization: VPN, proxy, Tor, hosting, exposed ports | `criminalip.io` → My Information → API |
| `GTI_KEY` | Aggregated verdict from multiple analysis engines | `virustotal.com` → API Key |
| `WEBHOOK_URL` | Sends high-severity alerts to Slack, Discord or your own endpoint | The channel your team uses |

They are loaded from the menu, **option 10**. The application asks for them one by one and stores them itself.

**There are no environment variables to define.** I manage credentials myself precisely so nobody has to edit shell files or export values by hand. They are stored in `~/.soc-analyzer/`, outside the project folder and with permissions restricted to your user.

### Running

```bash
python3 soc.py        # macOS and Linux
python  soc.py        # Windows
```

A menu opens. You choose an option by typing its number. The menu is in Spanish; this is what each entry means:

| Menu entry | Meaning |
|---|---|
| **A.** Análisis completo | Full analysis (does everything, steps 1 to 4) |
| **1.** Cargar dataset | Load dataset |
| **2.** Detección y correlación | Detection and correlation |
| **3.** Enriquecer con Threat Intelligence | Enrich with threat intelligence |
| **4.** Generar informe | Generate report |
| **5.** Ver incidentes | View incidents |
| **6.** Ver enriquecimiento | View enrichment |
| **7.** Ver alertas (detalle) | View alerts (detail) |
| **8.** Guardar alertas e incidentes | Save alerts and incidents |
| **9.** Notificar alertas altas al equipo | Notify the team of high alerts |
| **10.** Claves de API | API keys |
| **11.** Diagnosticar claves de API | Diagnose API keys |
| **12.** Whitelist corporativa | Corporate whitelist |
| **13.** Ajustes de detección | Detection settings |
| **14.** Redacción asistida (opcional) | Assisted writing (optional) |
| **15.** Verificar instalación | Verify installation |
| **0.** Salir | Exit |

**Start with option 15.** It verifies that the environment is complete and that the rules work. If something is missing, it tells you what.

**Then choose `A`.** It runs the four stages in order. Those that cannot run (enrichment if you did not load keys, for example) are skipped with a notice and the rest continues.

Options 1 to 4 do the same one at a time, when you want to review a specific step.

You can also run the verification without entering the menu:

```bash
python3 autotest.py
```

It returns exit code `0` if everything is fine and `1` if there are failures, so it can be hooked into a continuous integration flow.

---

## Why Python and why no libraries

### Why Python

Three reasons, in order of weight.

**It is where it needs to be.** It comes preinstalled on macOS and Linux, and on Windows it is a one-step fix. A tool the team has to be able to clone and use the same day cannot start by asking them to install a platform.

**It can be read without knowing how to program.** The detection logic is the content of this tool, not its implementation. An analyst has to be able to open the rules file and verify that the criterion is what they think it is. That ruled out languages whose syntax requires prior training to audit a condition.

**It had everything I needed in its standard library.** CSV and JSON reading, network range comparison, HTTP requests, date handling and paths portable across systems. Nothing this project does forced me outside of it.

### Why no external libraries

It is the most consequential decision I made, and the one that cost me the most work to sustain: I had to write my own YAML reader instead of using the usual one.

**It is not an aesthetic preference.** On macOS with Homebrew and on recent Linux distributions, `pip install` fails with `externally-managed-environment` (PEP 668), and fixing it forces you to create virtual environments. For a tool meant to be cloned and used by anyone on the team, that friction is paid for in adoption: half the people never reach the first run.

**And there is a second, security reason.** Every external dependency is supply-chain attack surface. In a security analysis tool, bringing in third-party code that nobody on the team reviewed seemed hard to justify.

If you have PyYAML installed, I detect it and use it. If not, it works anyway.

---

## Design decisions

The decisions that shape the tool, and why I made them.

### The tool analyzes. It does not contain, notify on its own or execute

The report reflects this at all times: it distinguishes what the application measured from what a person declared. Containment times appear as a deadline committed by the analyst, not as a measurement. The response protocol is listed as what should be done, and stays under the signature of whoever issues the document.

A report that claims to have executed actions nobody verified falls apart at the first follow-up question, and in incident analysis that is worse than not having reached a conclusion.

### I claim nothing without the evidence behind it

Each alert shows the specific events that generated it. The report states explicitly what it cannot assert with the available telemetry, and closes with a confidence level per finding: what is read directly from the log has high confidence; what depends on data declared by the organization, medium.

That same criterion led me to remove a MITRE ATT&CK technique that I had added myself. The file-access rule declared T1039 (Data from Network Shared Drive), but the logs do not say where the file resides. It was a reasonable assumption, not a finding. Today the mapping stops at the Collection tactic (TA0009) and explains why.

A mapping that does not distinguish what was observed from what was assumed stops being verifiable, which was the only thing that made it valuable.

### Detection does not depend on lists of known indicators

The three rules compare observed activity against the behavior the organization itself declares legitimate: its egress ranges, its working hours, its service accounts.

That is why they would have detected the incident on the day it happened, without waiting for any address to appear on a public list. That is the loop this project set out to close.

### Thresholds and exclusions are configuration, not code

A statement can set five failed attempts, but an attacker who succeeds on the fourth would go unnoticed. All thresholds, working hours and the corporate whitelist are adjustable without touching the program: from configuration files or from the menu itself.

### Credentials live outside the project folder

In `~/.soc-analyzer/`, with permissions restricted to the user. Updating the application means replacing its folder, and the keys cannot disappear in that operation.

I treat the webhook URL like an API key. It does not look like one, but it is: whoever has it can post to your team's channel without any other form of authentication.

### The language model rewrites. It does not calculate

Assisted writing is optional, runs on your own machine and receives only aggregated data, never the original logs. It is limited to one paragraph addressed to management, which I explicitly require to contain no figures, a condition I then verify.

Everything else in the report (incidents, timeline, enrichment, recommendations, appendices) is generated deterministically: the same input data produces the same report.

I had to remove a second assisted section I had added earlier. It wrote quantities in words ("five failed attempts", "two hundred fifty seconds") and so got entirely past the check that looks for invented figures, which works on digits. A section that added no data and did add a path to error is not fixed: it is removed.

### Every time in the report declares its time zone

A timestamp without a zone cannot be correlated with another system's log, a provider or an authority. And that is exactly what an incident report is for.

The zone is declared once in the header, and every time the tool produces is calculated in it, not in the zone of the machine running the analysis. If someone runs the analysis from another country, the report still states the time of the analyzed organization.

### It works the same on Windows, macOS and Linux

Not as an aspiration, but verified: portable paths, PDF converter lookup on all three systems, credential protection with each one's own mechanism, and interface characters that degrade to ASCII when the terminal does not support Unicode, which is usual in the Windows console.

### Every change is recorded with its rationale

The CHANGELOG does not document what I changed, but why. A decision without its reason written down gets reverted out of ignorance six months later, and that is the most expensive mistake a long-lived project can make.

### The application verifies itself

120 automatic checks cover detection logic, report consistency, portability and credential handling. Each one corresponds to a specific defect I once found, and exists so it does not come back.

The logic checks matter most: they build in-memory datasets where I already know the correct answer, and verify that each rule finds it. Four failures followed by a successful access must not generate an alert if the threshold is five. If I touch the code and that condition stops holding, the check detects it.

---

## Assumptions

What I take as true, and which should be reviewed before applying the tool to an environment different from the analyzed one.

**About the input data**

- The timestamps in the logs carry no time zone. I interpret them in the one the organization declares in its configuration.
- The file-access log has no source address, so those alerts cannot be linked to an address on their own.
- The type of information in each file is inferred from its name, which is the only thing the telemetry gives me. Confirmation is up to the data owner.

**About the organization's configuration**

- The whitelist reflects all legitimate egress ranges. A new, undeclared range produces the same result as an adverse origin.
- The declared working schedule is the one that actually applies.

**About the scope of the analysis**

- The analyzed logs are the only source available. I cannot determine what the compromised accounts did on other systems, nor confirm that information left the perimeter.
- The rules only raise an alert when the access was successful. Attempts that do not succeed are left out, and the report declares this as a blind spot.

---

## Input data

The three files go in `data/`. The repository includes a sample set so you can try the application immediately.

**`auth_events.csv`**

```csv
timestamp,username,source_ip,result
2026-06-27 02:04:50,jperez,203.0.113.77,login_success
```

| Field | Description |
|---|---|
| `timestamp` | Date and time, format YYYY-MM-DD HH:MM:SS |
| `username` | User attempting to authenticate |
| `source_ip` | Source IP address |
| `result` | `login_success` or `login_failed` |

**`file_access.json`**

```json
[
  {
    "timestamp": "2026-06-27 02:09:03",
    "username": "jperez",
    "file_name": "customer_database_export.csv",
    "classification": "confidential",
    "action": "download"
  }
]
```

| Field | Description |
|---|---|
| `timestamp` | Date and time, same format as the CSV |
| `username` | User accessing the file |
| `file_name` | File name |
| `classification` | `public`, `internal` or `confidential` |
| `action` | `read` or `download` |

**`whitelist_corporativo.yaml`**

```yaml
rangos_ip_confiables:
  - 10.10.0.0/16      # Internal corporate network
  - 198.51.100.0/24   # VPN egress range

cuentas_de_servicio:
  - admin_svc
```

You can edit it by hand or from menu option 12, which validates what you type and shows the impact before saving.

---

## Detection rules

| Rule | What it looks for | MITRE ATT&CK | Severity |
|---|---|---|---|
| **R1** | N or more authentication failures from the same address within a time window, followed by a successful access from that same address | T1110.001 Password Guessing | High |
| **R2** | Access to confidential files outside the declared working hours | Collection tactic (TA0009), no technique assigned | High if download, medium if read |
| **R3** | Successful access from an address outside the whitelist ranges | T1078 Valid Accounts | Medium |

**About severities.** R1 and R2 flag accomplished facts. R3 on its own is context, not proof of adverse activity: it could be an employee traveling. Its value appears when it is correlated with the others on the same user or the same address.

**When an incident exceeds the severity of its alerts.** The incident severity inherits from its most serious alert, except in two cases that raise it to critical: an access with a valid credential without prior failures (the credential was already compromised and no rule based on counting failures can see it) and the download of confidential information, which stops being improper access and becomes extraction.

**Which rules consult the whitelist.** R3 compares the origin against the declared ranges. R2 and R3 exclude service accounts. R1 does not consult it on purpose: a brute force from a corporate address is still a brute force.

---

## Corporate whitelist

It excludes from the analysis the addresses and accounts you already know are legitimate. On the sample set it avoids 21 false positives from internal network and VPN access.

It is configured in two ways: by editing `data/whitelist_corporativo.yaml`, or from menu option 12, which also:

- **Validates the CIDR before saving.** A mistyped range in the file breaks the whole dataset load, and the error appears later, on another screen, with no apparent relation to what you touched.
- **Tells you how many alerts the item you are adding would avoid**, on the current analysis. A whitelist is touched to reduce false positives: seeing how many it reduces turns a blind decision into one with evidence.
- **Warns if the range is too broad.** Adding `0.0.0.0/0` does not produce an error: it produces silence. It disables the unusual-origin rule entirely and the application would keep reporting zero alerts as if everything were in order. It is the easiest way to break a detection without noticing.
- **Reloads the dataset on exit**, which is the step nobody remembers.

---

## Threat intelligence enrichment

For each address involved in an incident I query the sources whose keys are configured, and show what each one said separately, without reducing it to a single score.

That criterion responds to something I verified: no platform classifies all addresses correctly. One may assign low severity to an address with thousands of public reports; another may describe as normal one that is documented as hostile. Showing the sources side by side exposes the discrepancy instead of hiding it behind an average.

### Before querying, I discard

Addresses in reserved ranges have no possible reputation. Querying them spends quota and returns misleading results, so I detect and skip them, stating the reason with its reference standard:

```
     addresses analyzed ........... 5
     queried ...................... 4
     skipped (reserved range) ..... 1

  Skipped:
     203.0.113.77  documentation TEST-NET-3 (RFC 5737)
```

I recognize private ranges (RFC 1918), documentation (RFC 5737), loopback, link-local, carrier-grade shared space (RFC 6598), multicast and ranges reserved for future use.

### Other decisions

- **I query per incident, not per alert.** Several alerts share an address. On the sample set, this lowers queries from 12 to 5.
- **Local cache.** Results are kept in `cache/`. An address already queried does not consume quota again, and the analysis can be repeated offline.
- **Errors do not interrupt.** If a source does not respond, I record the reason (key rejected, limit reached, no connection) and continue with the others.
- **I record the query date.** An address's reputation changes from one week to the next. Without the date, the table is neither reproducible nor auditable, and six months later nobody can tell whether a different result means the address changed or the query was done wrong.

---

## Correlating alerts into incidents

The same activity triggers several rules. An unauthorized access followed by the download of three files generates five separate alerts, when in reality it is a single fact. Read separately, the sequence that connects them is lost, and that is precisely what reveals the severity.

I group alerts that share a user or an address within a configurable time window. The relationship is transitive: if A links to B, and B to C, the three form one incident even though A and C share nothing with each other.

On the sample set, correlation reduces 12 alerts to 5 incidents.

---

## Webhook notification

A report is read when someone opens it. A high-severity alert at three in the morning on a Sunday needs to arrive sooner.

As soon as detection and correlation finish, the application offers to notify the team. It goes there and not at the end on purpose: the point of a webhook is speed, and waiting for the report to be written and the PDF converted wastes exactly that.

- **Three destinations, detected from the URL.** Slack, Discord and any custom endpoint accept a POST with a JSON body, but expect different keys: `text` in Slack, `content` in Discord, free structure in the rest. Sending one the other's body does not arrive and gives no visible error, so I infer the format from the domain instead of asking you to declare it.
- **A single grouped message, not one per alert.** Six messages in a row are unreadable in a channel, and they also collide with sending limits.
- **I show you the exact body before sending it, and wait for confirmation.** A notification travels to a channel, a looser destination than a classified report: it is forwarded, quoted and hosted on a third-party platform. Seeing what goes out is the only way to know what goes out.
- **I warn if the destination is a public capture service** (webhook.site, RequestBin and equivalents). They do not authenticate whoever reads: anyone with the URL sees the content. They are fine for testing with sample data, not for operating with real logs.

To try it without anyone's permission, webhook.site gives you a URL instantly and shows on screen what arrives.

---

## Moving the detection to the SIEM

This project was born because a SIEM did not detect a credential compromise that an analyst did find by reviewing the logs by hand. Detecting it with this tool solved half the problem. The other half is that the SIEM detects it by itself next time.

Before generating the report, the application offers to translate rule R1 into the YARA-L 2.0 language of Google SecOps and leave it in `output/reglas/R1_fuerza_bruta.yaral`.

I chose R1 over the others for two reasons: it is the rule that identified the compromise, and it is the only one of the three that exercises correlation between events (two event variables joined by a marker, a time window and a count). R2 and R3 are single-event rules and do not show what makes the language interesting.

The thresholds come from your configuration; they are not written in the code. If the application is at four failures and the rule said five, the report would claim that the deployed rule reproduces the detection that produced the findings, and that would be false.

The explanation of the structure travels inside the file, as header comments. That way the file remains valid YARA-L and can be pasted into the SecOps rule editor without editing anything. A separate document drifts away from the rule at the first modification.

Deployment in the SIEM, validation in test mode and threshold tuning belong to the Detection Engineering team, and the report declares them as pending, not as done.

---

## Incident report

I generate the report in three formats from a single source:

| File | What for |
|---|---|
| `informe_incidente.pdf` | The deliverable. Cover page, formatted tables, classification on each page and numbering |
| `informe_incidente.html` | Browser-formatted version. Lets you print to PDF if there is no converter |
| `informe_incidente.md` | Plain text, to edit or version |

The content comes from a single source, the Markdown, which I convert to HTML and lay out with a print stylesheet. There are no two versions of the text that could diverge.

It is designed so that someone who has not seen the dataset understands three things: what happened, how it was detected and what should be done.

| Section | What it answers |
|---|---|
| Executive summary | What happened, how many accounts it reached and over what period |
| How it was detected | The three criteria and why each one signals an anomaly |
| Timeline | The alerts placed at the time of day and in order of sequence |
| Identified incidents | One by one, with their sequence and intelligence context |
| Intelligence context | What each source reported about each address, and when it was queried |
| Scope and limitations | What cannot be asserted with the available information |
| Impact | What information was reached and what decisions it opens |
| Response timeline | What was measured and what was declared |
| Actions | What the tool did and what falls to the analyst |
| Recommendations | Detection and pending investigation |
| Conclusion | With the confidence level of each finding |
| Appendices A, B and C | Alerts, ATT&CK mapping and indicators of compromise |

All the content is derived from the data: there is no fixed text describing findings. If the input set changes, the report changes. When the analysis identifies nothing relevant, the report says so instead of generating an empty document.

The limitations section is not a formality. A report that claims more than the evidence supports falls apart at the first follow-up question.

The TLP classification and its handling instruction are derived from each other. They used to be two independent texts that nobody kept in sync, and they did not match: the cover said AMBER, which allows sharing with the recipient's clients, while the notice required designated recipients. Faced with two rules, the reader applies the one that suits them and the classification stops restricting.

---

## Assisted writing (optional)

The application can use a language model that runs on your own machine, through Ollama, to write the paragraph addressed to management.

It is disabled by default. Without it the report is complete, just without that paragraph.

### Why a local model and not a cloud service

Sending the logs to an external service means sending usernames, internal addresses, file names and organizational structure of the analyzed organization. In a professional context that usually constitutes a contractual breach and, depending on the sector, a regulatory one too.

With Ollama the model runs on the analyst's machine and the data does not leave it.

### What it does and what it does not

| It does | Rewrite a set of already-calculated facts into prose |
|---|---|
| **It does not** | Calculate, deduce or contribute information of its own |

That separation is deliberate. The facts are produced by deterministic logic, which is reproducible and auditable: the same dataset always generates the same report. The model only changes the form. If I let it produce facts, the report would lose the two properties that make it usable as evidence.

I send it only aggregated data (quantities, dates, account names) and never the original logs. I explicitly ask it not to use figures, and then I verify it: if the text contains a number, I discard it.

### How to choose the model

I do not recommend a model, and that is deliberate. Open-weight models are released on a weekly basis and any fixed recommendation goes stale quickly. Instead I give you the criterion.

What matters for this task is instruction following, not knowledge of information security. The model rewrites already-calculated facts while respecting strict constraints: no figures, one paragraph, no formatting. That is pure instruction following.

| Model | Download | Memory | What it is good for |
|---|---|---|---|
| `llama3.2:3b` | 2.0 GB | 8 GB | The lightest. Enough for this task |
| `llama3.1:8b` | 4.7 GB | 16 GB | Better instruction following |
| `qwen2.5:7b` | 4.7 GB | 16 GB | Good performance in Spanish |
| `mistral:7b` | 4.1 GB | 16 GB | Fast inference |

Start with the lightest. If it does not convince you, try one of 7 or 8 billion parameters before scaling up. Note that the generated paragraph is written in Spanish.

Menu option 14 checks the three conditions (Ollama installed, service running, some model downloaded) and, at the first one that is missing, shows you the exact command for your system.

I do not download or install Ollama. A security analysis tool downloading binaries from the Internet and running them introduces a supply-chain risk that is not appropriate to take on.

---

## Output files

Everything goes to `output/`:

| File | Content |
|---|---|
| `informe_incidente.pdf` | The deliverable |
| `informe_incidente.html` | Same information, for browser |
| `informe_incidente.md` | Same information, plain text |
| `alertas.json` | Complete alerts with their evidence. A SIEM ingests it without conversion |
| `alertas.csv` | One row per alert, to open in a spreadsheet |
| `incidentes.json` | Alerts grouped by fact, with their timeline |
| `iocs.csv` | Indicators, to paste into a tool |
| `iocs.json` | Indicators in STIX 2.1, to share with another team |
| `reglas/R1_fuerza_bruta.yaral` | The detection rule for the SIEM |

---

## Configuration

Parameters live in `config.yaml`, commented and editable with any text editor. It is created automatically the first time you run the application.

```yaml
organizacion: NovaBank Corp          # organization name
analista: Eduardo Perez              # analyst name
identificador_informe: IR-2026-0001  # report ID
version_informe: v1
clasificacion_tlp: AMBER+STRICT
zona_horaria_utc: -4.0
zona_horaria_nombre: VET

deteccion:
  fuerza_bruta_min_fallos: 5     # how many failures trigger the rule
  fuerza_bruta_ventana_min: 10   # within how many minutes
  horario_inicio: 8              # start of the working day
  horario_fin: 20                # end of the working day
  dias_habiles: [0, 1, 2, 3, 4]  # 0=Monday ... 6=Sunday
  ventana_correlacion_min: 60    # group alerts of the same fact
```

Option 13 shows the current configuration and lets you reload it without restarting.

About the time zone: I store it as a fixed offset from UTC and not as a zone name. Python's `zoneinfo` module needs the operating system's zone database, which Windows does not ship, and using it would force installing an external package.

---

## Project structure

```
soc-analyzer/
├── soc.py                 Main program and menu
├── ingesta.py             Reading and validation of input files
├── deteccion.py           The three detection rules
├── correlacion.py         Grouping alerts into incidents
├── inteligencia.py        Threat intelligence source queries
├── mitre.py               Local ATT&CK catalog (generated, do not edit)
├── informe.py             Report writing
├── documento.py           HTML layout and PDF conversion
├── yaral.py               Translation of R1 to Google SecOps language
├── notificacion.py        Sending high alerts to a webhook
├── whitelist.py           Corporate whitelist editing
├── asistente.py           Assisted writing with a local model (optional)
├── credenciales.py        API key management
├── salidas.py             Persistence of alerts and incidents
├── config.py              Configuration loading and saving
├── lector_yaml.py         YAML reading without external dependencies
├── autotest.py            120 automatic checks
├── config.yaml            Adjustable parameters (created on first start)
├── CHANGELOG.md           Change log, with the rationale of each one (Spanish)
├── data/                  Input files
├── cache/                 Intelligence query cache
└── output/                Generated files
```

---

## Versions

The version in use is shown in the application header and in the automatic verification.

Changes for each version are in `CHANGELOG.md` (in Spanish), with the detail of what was added, what changed in behavior and which design decision motivated each change.

---

## License

MIT. See the [LICENSE](../LICENSE) file at the repository root. Keep the copyright notice in copies and derivative works.

The sample data is synthetic. Use the tool only on logs you are authorized to analyze.
