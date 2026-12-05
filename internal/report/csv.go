package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/Jamels/netwatch/internal/network"
	"github.com/Jamels/netwatch/internal/privacy"
)

// WriteSamplesCSV writes RFC 4180 CSV rows with explicit units, provenance, and status columns.
func WriteSamplesCSV(w io.Writer, samples []network.Sample) error {
	cw := csv.NewWriter(w)
	header := []string{
		"seq", "timestamp", "elapsed_ms", "marker_id", "marker_label", "interface", "connectivity",
		"ssid", "bssid", "rssi_dbm", "rssi_status", "rssi_source",
		"noise_dbm", "noise_status", "snr_db", "snr_status",
		"freq_mhz", "band", "channel", "channel_width_mhz", "wifi_standard",
		"tx_rate_mbps", "rx_rate_mbps",
		"gw_ip", "gw_rtt_ms", "gw_status", "gw_source",
		"ext_target", "ext_rtt_ms", "ext_status", "ext_source",
		"dns_target", "dns_rtt_ms", "dns_status",
		"public_ip", "delayed", "missed_before", "is_demo",
		"wifi_security", "ap_vendor", "ap_vendor_source", "ap_alias",
		"gw_mac", "router_vendor", "router_vendor_source",
		"router_model", "router_model_source", "router_alias",
		"is_vpn", "topology_note",
	}
	if err := cw.Write(header); err != nil {
		return err
	}

	for _, s := range samples {
		row := []string{
			strconv.FormatInt(s.Seq, 10),
			s.Timestamp.UTC().Format(time.RFC3339Nano),
			strconv.FormatInt(s.ElapsedMs, 10),
			strconv.FormatInt(s.MarkerID, 10),
			privacy.SanitizeCSVCell(s.MarkerLabel),
			privacy.SanitizeCSVCell(s.InterfaceName),
			string(s.Connectivity),
			csvStringMetric(s.Wireless.SSID),
			csvStringMetric(s.Wireless.BSSID),
			csvIntMetric(s.Wireless.RSSI),
			string(s.Wireless.RSSI.Status),
			privacy.SanitizeCSVCell(s.Wireless.RSSI.Source),
			csvIntMetric(s.Wireless.NoiseFloor),
			string(s.Wireless.NoiseFloor.Status),
			csvIntMetric(s.Wireless.SNR),
			string(s.Wireless.SNR.Status),
			csvIntMetric(s.Wireless.FrequencyMHz),
			csvStringMetric(s.Wireless.Band),
			csvIntMetric(s.Wireless.Channel),
			csvIntMetric(s.Wireless.ChannelWidthMHz),
			csvStringMetric(s.Wireless.Standard),
			csvFloatMetric(s.Wireless.TxRateMbps),
			csvFloatMetric(s.Wireless.RxRateMbps),
			csvStringMetric(s.Perf.GatewayIP),
			csvFloatMetric(s.Perf.GatewayRTT),
			string(s.Perf.GatewayRTT.Status),
			privacy.SanitizeCSVCell(s.Perf.GatewayRTT.Source),
			privacy.SanitizeCSVCell(s.Perf.ExternalTarget),
			csvFloatMetric(s.Perf.ExternalRTT),
			string(s.Perf.ExternalRTT.Status),
			privacy.SanitizeCSVCell(s.Perf.ExternalRTT.Source),
			privacy.SanitizeCSVCell(s.Perf.DNSTarget),
			csvFloatMetric(s.Perf.DNSRTT),
			string(s.Perf.DNSRTT.Status),
			csvStringMetric(s.Perf.PublicIP),
			strconv.FormatBool(s.Delayed),
			strconv.Itoa(s.MissedBefore),
			strconv.FormatBool(s.IsDemo),
			csvStringMetric(s.Wireless.Security),
			csvStringMetric(s.Wireless.BSSIDVendor),
			privacy.SanitizeCSVCell(s.Wireless.BSSIDVendor.Source),
			csvStringMetric(s.Wireless.APAlias),
			csvStringMetric(s.Perf.GatewayMAC),
			csvStringMetric(s.Perf.RouterVendor),
			privacy.SanitizeCSVCell(s.Perf.RouterVendor.Source),
			csvStringMetric(s.Perf.RouterModel),
			privacy.SanitizeCSVCell(s.Perf.RouterModel.Source),
			csvStringMetric(s.Perf.RouterAlias),
			strconv.FormatBool(s.Perf.IsVPN),
			privacy.SanitizeCSVCell(s.Perf.TopologyNote),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func csvStringMetric(m network.StringMetric) string {
	if !m.Status.IsAvailable() {
		return ""
	}
	return privacy.SanitizeCSVCell(m.Value)
}

func csvIntMetric(m network.IntMetric) string {
	if !m.Status.IsAvailable() {
		return ""
	}
	return strconv.Itoa(m.Value)
}

func csvFloatMetric(m network.FloatMetric) string {
	if !m.Status.IsAvailable() {
		return ""
	}
	return fmt.Sprintf("%.3f", m.Value)
}
