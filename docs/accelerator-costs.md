# WaterGuard costs

*Cybersecurity investigation and response coordination for small water utilities.*

[Back to the WaterGuard overview](solution-accelerator-overview.md).

**Model basis:** Monitoring uses Microsoft-Decision-1.1; the five other custom
agents use GPT-6.1 Sol. Sol consumption below uses current Azure Global Standard
short-context rates.
See the [migration guidance](model-migration-plan.md).

## Ballpark running costs

**Scope: accelerator software/services, collector/forwarder, its DMZ/firewall
boundary, Azure connectivity and security licensing only.** Existing plant
equipment, PLC/HMI/operations desktops, utility staffing and general plant
operating costs are excluded.

The reference configuration uses West US 3, 730 service hours/month,
one collector/forwarder host, one Azure Standard firewall and one Azure
`VpnGw1AZ` gateway. The physical DMZ firewall supplies the other VPN termination.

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
| Foundry reasoning/text consumption | GPT-6.1 Sol Global Standard, short context: 48 Responses exchanges/day for 30 days, each averaging 35,000 input + 2,000 total billable output tokens (including reasoning), at $2/$10 per million input/output tokens. Monthly usage: 50.4 million input + 2.88 million output tokens. Not 48 complete five-agent investigations/day. | **$129.60** |
| Monitoring decision-model consumption | Microsoft-Decision-1.1, model version 1, through the Microsoft decision API. Confirm its own quoted token rates and measured usage/decision frequency; do not substitute Sol token prices. Decision packets must fit its 32K input limit. Separate from Sol Responses consumption and Perception. | **Variable; not included in priced subtotal** |
| Queues, playbooks/jobs and email delivery | Explicit usage allowance for queue polling, Logic Apps executions/connectors, dispatch-job compute and Communication Services email; excludes the separately priced Blob/Cosmos operations above | **$10.00 allowance** |
| Collection-health and process alerts | Two five-minute scheduled-query rules at $1.50/rule-month; their log ingestion is already counted above | **$3.00** |
| VNets, DMZ subnets, NSGs, routes, managed identities and RBAC | No separate base instance fee for these configuration objects; underlying services, traffic and diagnostics are priced in their own rows | **$0 base fee** |
| **Priced Azure subtotal** | **Sum of the numeric Azure rows above, including Sol consumption and the $10 allowance; before Microsoft-Decision-1.1 consumption and the other quoted/variable additions** | **$1,779.64 (about $1,780)** |
| Entra ID P1 **or** P2 | P1: $7/user/month; P2: $10/user/month, both paid yearly. Five users would be $35 or $50/month. Do not buy both for the same user; qualifying existing Microsoft 365 plans may already cover them. | **$7 or $10 per uncovered user** |
| Defender for the collector/accelerator servers | Servers Plan 1: $0.00672/server-hour; Plan 2: $0.02/server-hour. Price only eligible hosts requiring coverage; select one plan, not both. Other Defender workload entitlements require a separate check. | **About $5 or $15 per uncovered server** |
| Perception Attack Investigation Agent | Outcome-based PAYG; use the tenant estimator for expected investigations/outcomes. Add any missing qualifying Defender P2 workload entitlement; no numeric tenant estimate obtained. | **Variable; estimate pending, not $0** |
| Other Azure usage or selected production options | Internet/P2S egress, incremental DNS/endpoint/storage capacity, longer log retention/archive/querying, independent exports/restores, extra replicas/DR, build/CI runners or ACR tasks, certificate services and paid Azure support must be priced if used. Dedicated Container Apps profiles/environment private endpoints can add fees not assumed above. | **Usage / selected option; not in subtotal** |
| One-time collector/DMZ and accelerator setup | Installation, network rules, source integration and commissioning of this solution only; not utility equipment or general plant operations | **Separate implementation quote** |

**Monthly cost summary**

- **Priced Azure services:** approximately **$1,780/month**, including **$129.60/month** for Sol under the usage assumptions below.
- **Additional budget:** collector/DMZ hosting and firewall, uncovered Entra and Defender licences, Decision consumption, Perception and selected Azure extras.

**Usage and licensing assumptions**

- **Log volume:** 30 GB/month is an example, not measured production demand. Confirm Sentinel unified or legacy billing before applying the combined ingestion rate.
- **Models:** Monitoring uses Microsoft-Decision-1.1; the five other custom agents use GPT-6.1 Sol. Actual charges depend on measured usage and each model's rates.
- **Token usage:** the Sol estimate assumes 35,000 input and 2,000 total output tokens per exchange, including reasoning. The 2,000-token average is a budgeting assumption, not the configured 8,192-token output limit. Multi-step calls, retries and IQ tool exchanges increase costs; longer contexts have different rates. Sol token assumptions do not apply to Decision.
- **Discounts:** no cache-hit, Flex, provisioned-throughput or negotiated discount is assumed.
- **Collector polling:** approximately 10-second collection and 2-second local outbox checks use the collector host, not an AI call per poll.
- **Workflow allowance:** queue polling and workflow requests consume the allowance. One 15-second loop makes approximately 173,000 checks in 30 days.
- **Licensing:** no free grants, trial licences or spare tenant entitlements are assumed.
- **Production capacity:** higher volumes, redundancy and recovery requirements can increase costs.
- **Perception:** use [Estimate costs](https://aka.ms/perceptioncostestimator) after tenant sign-in for an outcome-based PAYG estimate. Check its [cost guidance](https://learn.microsoft.com/en-us/security/agentic-security/agentic-security-manage-costs) and [prerequisites](https://learn.microsoft.com/en-us/security/agentic-security/agentic-security-get-started). Security Copilot SCU rates are not interchangeable; a Perception budget sends notifications rather than enforcing a hard cap.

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
the security licensing references. GPT-6.1 Sol token rates were checked
December 24 against the retail API's West US 3 `Azure OpenAI GPT6` product:
`6.1-sol ShortCo Inp Std Gl 1M Tokens` at $2 and
`6.1-sol ShortCo Opt Std Gl 1M Tokens` at $10 per million tokens.
Other meters are planning references, not a newly retrieved
account-specific price sheet.
Defender server rates above use the nontrial West US 3 `Standard P1 Node` and
`Standard P2 Node` meters, not the discounted MDATP-benefit meter.
