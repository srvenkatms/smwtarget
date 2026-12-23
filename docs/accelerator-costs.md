# WaterGuard costs

*Cybersecurity investigation and response coordination for small water utilities.*

[Back to the WaterGuard overview](solution-accelerator-overview.md).

**December 23 source migration:** Monitoring selects Decision 1.1; all five
other owned agents now select GPT-6.1 Sol (`2026-09-29`). The dated Luna cost
basis below is historical, not a Sol quotation or current deployment inventory.
Sol calls allow 8,192 total output tokens including medium-effort reasoning;
existing daily/call limits stay unchanged. Obtain actual Sol and Decision usage
and rates before treating the model subtotal as complete. See the
[migration guidance](model-migration-plan.md).

## Ballpark running costs

**Scope: accelerator software/services, collector/forwarder, its DMZ/firewall
boundary, Azure connectivity and security licensing only.** Existing plant
equipment, PLC/HMI/operations desktops, utility staffing and general plant
operating costs are excluded. There are no simulated plant VMs in this estimate.

**USD planning reference, December 22, 2026; not an invoice or fixed production
quote.** The reference configuration uses West US 3, 730 service hours/month,
one collector/forwarder host, one Azure Standard firewall and one Azure
`VpnGw1AZ` gateway. The physical DMZ firewall supplies the other VPN termination;
a second Azure gateway is not assumed. This is a costing configuration, not
confirmation of deployed topology, capacity or availability.

**Model basis:** this estimate uses Microsoft-Decision-1.1 for Monitoring and
`gpt-6-luna / 2026-09-22` for the other four roles, following the
[model and decision design](solution-accelerator-overview.md#model-and-decision-design).
The model migration is documentation-only so far; it does not change deployed
code, agent pins or the actual Azure bill.

| Component | Quantity / costing basis | Estimated USD/month |
|---|---|---:|
| Collector/forwarder host | One approved DMZ host, OS, local buffer disk and host maintenance. Use existing supported capacity or obtain a dedicated hardware/hosting quote; no PLC/HMI VM charges. | **Quote / allocated host cost** |
| DMZ and physical firewall/VPN peer | Segmentation, firewall appliance/capacity, VPN licence and support needed specifically for the collector boundary. Existing capacity can reduce incremental cost; Azure Firewall does not replace this local boundary. | **Quote / existing entitlement** |
| Azure Firewall Standard | One at $1.25/hour, plus 100 GB processed at $0.016/GB | **$914.10** |
| Azure VPN Gateway | One `VpnGw1AZ` at $0.21/hour; included connection allowances assumed | **$153.30** |
| Azure DNS Private Resolver | One inbound endpoint; no outbound endpoint or forwarding ruleset | **$180.00** |
| Private DNS zones and queries | Eleven zones, including queue and private app DNS, at $0.50/month + 1 million queries at $0.40/million | **$5.90** |
| Private endpoints and processing | Seven, including queue dispatch, at $0.01/hour + 200 GB aggregate billed traversals at $0.01/GB | **$53.10** |
| Azure public IPs and Container Apps networking | Three Standard IPv4 addresses at $0.005/hour + one managed Standard load balancer at $0.025/hour | **$29.20** |
| Container registry | One ACR Premium, $1.6666/day normalized to 730 hours; images within included storage | **$50.69** |
| AI Search | One Basic search unit at $0.101/hour; extra replicas/partitions priced separately | **$73.73** |
| API, orchestration and continuous workers | Two continuously active 0.25-vCPU/0.5-GiB containers, including cohosted Monitoring/intake loops; no separate charge for each custom agent definition | **$39.42** |
| Log Analytics / Sentinel ingestion | 30 GB/month total, including application, collector, firewall/VPN and diagnostics logs, at the $4.30/GB combined planning rate; do not add Log Analytics ingestion again | **$129.00** |
| Blob evidence, approved knowledge and case files | 100 GB Hot LRS average billed storage, including versions, plus 100,000 each write/read/other operations | **$2.42** |
| Cosmos DB context and workflow/case records | Serverless: 10 million RUs + 5 GB billed data/index storage | **$3.75** |
| Cosmos backup storage reserve | 20 GB billed periodic-backup storage at $0.12/GB; not a complete disaster-recovery or independent export plan | **$2.40** |
| Key Vault | Standard vault, 10,000 secret operations; no separate Standard vault instance fee | **$0.03** |
| Foundry reasoning/text consumption | GPT-6 Luna Global Standard, short context: 48 Responses exchanges/day for 30 days, each 35,000 input + 2,000 total billable output tokens (including reasoning), at $0.10/$0.50 per million tokens. Not 48 complete five-agent investigations/day. | **$6.48** |
| Monitoring decision-model consumption | Microsoft-Decision-1.1, model version 1, through the Microsoft decision API. Confirm its own quoted token rates and measured usage/decision frequency; do not substitute Luna token prices. Decision packets must fit its 32K input limit. Separate from the Luna Responses example above and from Perception. | **Variable; not included in priced subtotal** |
| Queues, playbooks/jobs and email delivery | Explicit usage allowance for queue polling, Logic Apps executions/connectors, dispatch-job compute and Communication Services email; excludes the separately priced Blob/Cosmos operations above | **$10.00 allowance** |
| Collection-health and process alerts | Two five-minute scheduled-query rules at $1.50/rule-month; their log ingestion is already counted above | **$3.00** |
| VNets, DMZ subnets, NSGs, routes, managed identities and RBAC | No separate base instance fee for these configuration objects; underlying services, traffic and diagnostics are priced in their own rows | **$0 base fee** |
| **Priced Azure subtotal** | **Sum of the numeric Azure rows above, including the $10 allowance; before Microsoft-Decision-1.1 consumption and the other quoted/variable additions** | **$1,656.52 (about $1,657)** |
| Entra ID P1 **or** P2 | P1: $7/user/month; P2: $10/user/month, both paid yearly. Five users would be $35 or $50/month. Do not buy both for the same user; qualifying existing Microsoft 365 plans may already cover them. | **$7 or $10 per uncovered user** |
| Defender for the collector/accelerator servers | Servers Plan 1: $0.00672/server-hour; Plan 2: $0.02/server-hour. Price only eligible hosts requiring coverage; select one plan, not both. Other Defender workload entitlements require a separate check. | **About $5 or $15 per uncovered server** |
| Perception Attack Investigation Agent | Outcome-based PAYG; use the tenant estimator for expected investigations/outcomes. Add any missing qualifying Defender P2 workload entitlement; no numeric tenant estimate obtained. | **Variable; estimate pending, not $0** |
| Other Azure usage or selected production options | Internet/P2S egress, incremental DNS/endpoint/storage capacity, longer log retention/archive/querying, independent exports/restores, extra replicas/DR, build/CI runners or ACR tasks, certificate services and paid Azure support must be priced if used. Dedicated Container Apps profiles/environment private endpoints can add fees not assumed above. | **Usage / selected option; not in subtotal** |
| One-time collector/DMZ and accelerator setup | Installation, network rules, source integration and commissioning of this solution only; not utility equipment or general plant operations | **Separate implementation quote** |

**Recurring accelerator total:** about **$1,657/month in the priced Azure
scenario**, plus collector/DMZ hosting and firewall costs, uncovered Entra and
Defender licences, Microsoft-Decision-1.1 consumption, Perception consumption and
any selected/unpriced Azure options. Quoted and variable rows are **not zero**.
This replaces the earlier
$730 partial baseline; Azure Firewall and networking are now explicit rather
than left in an incomplete allowance. No second shared-platform subtotal should
be added to this table.

**Usage and licensing assumptions:** the 30 GB log volume and model exchanges
are examples, not measured production demand. Monitoring uses
Microsoft-Decision-1.1 in the design; the four generative roles use GPT-6 Luna
Responses. Multi-step calls, retries, IQ tool exchanges, reasoning tokens and
complete investigations increase token use. The 2,000-token output assumption
includes reasoning, not just visible text; longer-context requests have
different rates. No cache-hit, Flex or provisioned-throughput discount is
assumed. The 35,000-token Responses example is not a valid input-size assumption
for Microsoft-Decision-1.1. Collector polling (~10 seconds)
and local outbox checks (~2 seconds) use the host above, not a per-poll AI call.
Queue polling and workflow requests consume the allowance: a single 15-second
loop makes about 173,000 checks in 30 days. Confirm actual Sentinel unified vs
legacy billing before using the combined ingestion rate. No free grants,
trial licences, negotiated discounts or spare tenant entitlements are assumed.
Production sizing, redundancy and recovery requirements can increase the bill.

Use [Perception Cost & usage > Estimate costs](https://aka.ms/perceptioncostestimator)
to export the outcome-based estimate after the required tenant sign-in.
[Perception cost guidance](https://learn.microsoft.com/en-us/security/agentic-security/agentic-security-manage-costs)
and [prerequisites](https://learn.microsoft.com/en-us/security/agentic-security/agentic-security-get-started)
describe its PAYG setup and qualifying workloads. Security Copilot SCU rates
must not be substituted; a Perception budget is a notification, not a hard cap.

Public pricing/billing references:
[Azure Retail Prices API](https://learn.microsoft.com/rest/api/cost-management/retail-prices/azure-retail-prices),
[Azure Firewall](https://azure.microsoft.com/en-us/pricing/details/azure-firewall/),
[DNS](https://azure.microsoft.com/pricing/details/dns/),
[VPN Gateway](https://azure.microsoft.com/pricing/details/vpn-gateway/),
[Container Registry](https://azure.microsoft.com/pricing/details/container-registry/),
[AI Search](https://azure.microsoft.com/pricing/details/search/),
[Sentinel billing](https://learn.microsoft.com/azure/sentinel/billing),
[Azure OpenAI pricing](https://azure.microsoft.com/pricing/details/azure-openai/),
[Microsoft-Decision-1.1](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/how-to/use-foundry-models-microsoft-decision),
[Container Apps billing](https://learn.microsoft.com/azure/container-apps/billing),
[Entra ID plans and prices](https://www.microsoft.com/en-us/security/business/identity-access/microsoft-entra-id#Plansandpricing),
[Defender for Cloud pricing](https://azure.microsoft.com/en-us/pricing/details/defender-for-cloud/),
[Azure retail pricing meters](https://prices.azure.com/api/retail/prices),
[Perception cost estimator (sign-in required)](https://aka.ms/perceptioncostestimator).
Most network/storage rates reuse the [November 19-20 retail review](phase-1.md#explicit-usage-retention-and-security-assumptions);
Firewall deployment and VPN gateway rates were rechecked December 22, as were
the security licensing references. GPT-6 Luna token rates were also retrieved
December 22 from the retail API's West US 3 `Azure OpenAI GPT6` product,
`6-luna ShortCo Inp Std Gl` and `6-luna ShortCo Opt Std Gl` meters, per one
million tokens. Other meters are planning references, not a newly retrieved
account-specific price sheet.
Defender server rates above use the nontrial West US 3 `Standard P1 Node` and
`Standard P2 Node` meters, not the discounted MDATP-benefit meter.
