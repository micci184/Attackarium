// Coarse network type for an observed source, from its ASN (#113 Phase A1).
//
// A short, versioned list of well-known cloud and hosting networks. Anything
// else is "unclassified", which does NOT mean residential or benign: the list
// only names networks whose operator is unambiguous. Change the list only with
// a new NETWORK_TYPE_VERSION so stored labels stay explainable.

export const NETWORK_TYPE_VERSION = "asn-v1";

export type NetworkType = "cloud" | "hosting" | "unclassified";

/** Large public clouds. */
const CLOUD_ASNS: ReadonlySet<number> = new Set([
  16509, // Amazon (AWS)
  14618, // Amazon (AWS)
  8987, // Amazon (AWS, EU)
  15169, // Google
  396982, // Google Cloud
  19527, // Google
  8075, // Microsoft
  31898, // Oracle Cloud
  45102, // Alibaba Cloud
  37963, // Alibaba Cloud (CN)
  132203, // Tencent Cloud
  45090, // Tencent Cloud (CN)
  136907, // Huawei Cloud
  36351, // IBM Cloud (SoftLayer)
]);

/** VPS and dedicated hosting providers. */
const HOSTING_ASNS: ReadonlySet<number> = new Set([
  14061, // DigitalOcean
  16276, // OVH
  24940, // Hetzner
  213230, // Hetzner Cloud
  63949, // Akamai Connected Cloud (Linode)
  20473, // Vultr (Constant)
  51167, // Contabo
  60781, // Leaseweb (NL)
  30633, // Leaseweb (US)
  28753, // Leaseweb (DE)
  9009, // M247
  12876, // Scaleway
  47583, // Hostinger
  62240, // Clouvider
]);

export function classifyNetwork(asn: number): NetworkType {
  if (CLOUD_ASNS.has(asn)) return "cloud";
  if (HOSTING_ASNS.has(asn)) return "hosting";
  return "unclassified";
}
