# MDAX / SDAX constituents and corporate domains: sources and notes

- **Validity:** composition effective **21 December 2026**, after the regular December review that STOXX announced on 3 Dec 2026. Researched 5 Dec 2026.
- **Files:** `mdax_domains.csv` (50 rows) and `sdax_domains.csv` (70 rows). Both use the header `company,domain,sector`.
- **Overlap:** no company appears in both lists, and no domain appears twice. Sectors are approximate.

## Method

1. **Baseline:** German Wikipedia constituent tables, checked against every STOXX/Deutsche Börse announcement since them.
   - MDAX table: "Stand 21. September 2026".
   - SDAX table: "Stand 14. Oktober 2026", sourced from boerse.de and retrieved 2026-11-07.
   - All regular and unscheduled changes from Dec 2025 to Dec 2026 were checked against the tables, and the tables matched them.
2. **December 2026 changes:** applied from the official STOXX component-change PDF dated 3 Dec 2026.
3. **Domains:** checked with HTTPS requests that followed redirects, on 5 Dec 2026. The final hostname was used where a site redirected to a different corporate host.

## December 2026 review (announced 3 Dec 2026, effective 21 Dec 2026)

Source: https://www.stoxx.com/documents/stoxxnet/Documents/News/2026/December/STOXX_Components_Changes_DAX_Blue_Chip_Indices_20261203.pdf

- **DAX:** no changes.
- **MDAX:**
  - Added: Befesa SA (LU1704650164), moving up from the SDAX.
  - Removed: SUSS MicroTec SE (DE000A1K0235), moving down to the SDAX.
- **SDAX:**
  - Added: Gerresheimer AG (DE000A0LD6E6), adesso SE (DE000A0Z23Q5), SUSS MicroTec SE.
  - Removed: Energiekontor AG (DE0005313506), Medios AG (DE000A1MMCC8), Befesa SA.
- **Before 21 Dec 2026:** SUSS MicroTec is still in the MDAX and Befesa is still in the SDAX. Energiekontor and Medios are still in the SDAX, and Gerresheimer and adesso are not yet included.

## Earlier 2026 changes (cross-checked against the baseline)

- **4 Mar 2026, unscheduled:**
  - Deutsche Wohnen left the MDAX because its free float fell below 10%.
  - Schaeffler moved from the SDAX to the MDAX.
  - Einhell joined the SDAX. Effective 9 Mar.
  - https://stoxx.com/auserplanmasige-wechsel-in-mdax-und-sdax-4-mar-2026/
- **Mar 2026 regular review, effective 23 Mar:**
  - MDAX: added Deutz, Salzgitter and Jenoptik; removed TeamViewer, Fielmann and Carl Zeiss Meditec.
  - SDAX: added Carl Zeiss Meditec, Fielmann, TeamViewer and init; removed Jenoptik, Salzgitter, Deutz and PSI Software.
  - https://stock3.com/news/auswahlindizes-planmaessige-anpassung-von-mdax-und-sdax-16963415
- **8 Apr 2026, unscheduled:** Gerresheimer left the SDAX because its audited annual report was late. Shelly Group joined. Effective 10 Apr.
  - https://stoxx.com/auserplanmasige-anpassungen-im-sdax-8-apr-2026/
- **Jun 2026 regular review, effective 22 Jun:**
  - DAX: HOCHTIEF in, Porsche SE out.
  - MDAX: added Porsche SE, Elmos and Siltronic; removed HOCHTIEF, Redcare and Ströer.
  - SDAX: changes included Basler and ASTA Energy Solutions in, Verve Group and ProSiebenSat.1 out.
  - https://stoxx.com/?p=83982
  - https://live.deutsche-boerse.com/news/benchmark-indices-rebalancing-of-the-dax-blue-chip-indices
- **10 Aug 2026, unscheduled:** Klöckner & Co left the SDAX after delisting and OHB joined. Effective 13 Aug.
  - https://stoxx.com/auserplanmasige-anpassungen-im-sdax-aug-10-2026/
- **Sep 2026 regular review, effective 21 Sep:** Ströer moved up to the MDAX and Hugo Boss moved down to the SDAX.
  - https://stoxx.com/stoxx-announces-scheduled-adjustments-to-dax-blue-chip-indices-sep-3-2026/
  - https://live.deutsche-boerse.com/news/index-compositions-stroeer-moves-up-to-the-mdax
- **1 Oct 2026, unscheduled:** Wüstenrot & Württembergische left the SDAX because it no longer had a Regulated Market listing. SGL Carbon joined. Effective 6 Oct.
  - https://stoxx.com/auserplanmasige-anpassungen-im-sdax-1-oktober-2026/
- **9 Oct 2026, unscheduled:** Nagarro left the SDAX because its free float fell below 10%. ProCredit Holding joined. Effective 14 Oct.
  - https://stoxx.com/auserplanmasige-anpassungen-im-sdax-9-oktober-2026/
- **23 Oct 2026, unscheduled:** tk accelis Group (a thyssenkrupp spin-off) was in the MDAX for one day only, 28 Oct 2026, and was then removed. It is not a constituent.
  - https://stoxx.com/auserplanmasige-anpassung-im-mdax-23-oktober-2026/
- **Since 23 Oct 2026:** web searches found no further unscheduled changes up to 5 Dec 2026.

## Other sources

- de.wikipedia.org MDAX (raw): https://de.wikipedia.org/w/index.php?title=MDAX&action=raw
- de.wikipedia.org SDAX (raw): https://de.wikipedia.org/w/index.php?title=SDAX&action=raw
- boerse.de weightings, cited by Wikipedia:
  - https://www.boerse.de/gewichtung/MDax-Aktien/DE0008467416
  - https://www.boerse.de/gewichtung/SDax-Aktien/DE0009653386
- ASTA Energy Solutions website (www.astagroup.com) comes from its EQS filings on live.deutsche-boerse.com.

The official full constituent lists on stoxx.com, deutsche-boerse.com and boerse-frankfurt.de were not fetched; those pages are rendered with JavaScript. Membership is therefore reconstructed from the official change announcements on top of the Wikipedia baseline. Every announced change was consistent with that baseline.

## Constituents headquartered outside Germany (included)

- **MDAX:**
  - Aroundtown SA (Luxembourg)
  - Befesa SA (Luxembourg)
  - RTL Group SA (Luxembourg)
- **SDAX:**
  - ASTA Energy Solutions AG (Oed, Austria; IPO Jan 2026)
  - Grand City Properties SA (Luxembourg)
  - Kontron AG (Linz, Austria)
  - Redcare Pharmacy NV (Venlo, Netherlands)
  - Shelly Group SE (Sofia, Bulgaria)
  - tonies SE (Luxembourg)
  - SAF-HOLLAND SE: Wikipedia gives Luxembourg, but the company has operated from Bessenbach, Germany since becoming an SE. Seat uncertain.
- **US parent, German seat:** ADTRAN Networks SE has a German seat but is majority-owned by ADTRAN Holdings (US).

## Uncertain or unverified entries

### Domains that could not be fetched from here

These requests timed out or were blocked (bot protection, 403/429, or connection errors). DNS does resolve for each, and all are long-established corporate domains:

- MDAX: www.bilfinger.com, www.deliveryhero.com, www.lufthansagroup.com, www.flatexdegiro.com, www.porsche.com, www.schaeffler.com
- SDAX: www.friedrich-vorwerk.de, www.pne-ag.com, www.baslerweb.com, www.draeger.com, about.sixt.com, www.normagroup.com

### Domain choices that need a judgment call

- **DWS Group:** www.dws.com and group.dws.com now redirect to deutsche-am.com, so DWS appears to have rebranded as "Deutsche AM". The file uses group.deutsche-am.com. The index name is still DWS Group GmbH & Co. KGaA.
- **TKMS:** www.tkms.com redirects to an unrelated US trucking firm (tkmslous.com). The file uses the corporate site **www.tkmsgroup.com** (the old thyssenkrupp-marinesystems.com redirects there).
- **LEG Immobilien:** www.leg-wohnen.de was used. An IR site exists at ir.leg-se.com, but www.leg-se.com did not respond. Legal form (AG or SE) is uncertain.
- **Dermapharm:** dermapharm.com works. www.dermapharm.de did not respond, and an IR site exists at ir.dermapharm.de.
- **MLP SE:** mlp-se.com resolves and loads. mlp-se.de timed out.
- **Hostnames taken from redirects:**
  - freenet: www.freenet-group.de redirects to www.freenet.ag
  - Ströer: www.stroeer.com redirects to www.stroeer.de
  - INDUS: www.indus.de redirects to indus.eu
  - Südzucker: www.suedzucker.de redirects to www.suedzuckergroup.com
  - CEWE: company.cewe.de redirects to www.cewe-group.com
  - SAF-HOLLAND: corporate.safholland.com redirects to safholland.com
- **Corporate subdomains used because the main domain is a consumer or shop site:**
  - CTS Eventim: corporate.eventim.de
  - PUMA: about.puma.com
  - Sixt: about.sixt.com
  - Hugo Boss: group.hugoboss.com
  - Ottobock: corporate.ottobock.com
  - Shelly: corporate.shelly.com
  - RTL Group: company.rtl.com
  - tonies: ir.tonies.com, because tonies.com redirects to a regional shop
- **Shared group domains:**
  - Carl Zeiss Meditec: www.zeiss.com. The company's pages sit under the parent ZEISS domain at www.zeiss.com/meditec-ag.
  - ADTRAN Networks: www.adtran.com is the parent group's domain.
- **Springer Nature:** group.springernature.com. The root path returned 404, but /gp/group returned 200.

### Company names

Legal forms (AG, SE, KGaA) are given as best known. A few may be out of date, for example LEG Immobilien, Douglas, Hornbach Holding, JOST Werke and Eckert & Ziegler.
