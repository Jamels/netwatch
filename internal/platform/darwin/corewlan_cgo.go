//go:build darwin && cgo

package darwin

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework CoreWLAN -framework CoreLocation -framework Foundation
#import <CoreWLAN/CoreWLAN.h>
#import <CoreLocation/CoreLocation.h>
#import <Foundation/Foundation.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *iface_name;
    char *ssid;
    char *bssid;
    char *error_msg;
    int power_on;
    int service_active;
    int associated;
    long rssi;
    long noise;
    double tx_rate;
    long channel_number;
    long channel_band;
    long channel_width;
    long phy_mode;
    long security;
    int has_security;
    int location_status;
} nw_cw_snapshot_t;

typedef struct {
    char *ssid;
    char *bssid;
    long rssi;
    long channel_number;
    long channel_band;
    long channel_width;
    long phy_mode;
} nw_cw_network_t;

static char* nw_strdup_ns(NSString *s) {
    if (s == nil) return NULL;
    const char *utf8 = [s UTF8String];
    if (utf8 == NULL) return NULL;
    return strdup(utf8);
}

static int nw_location_status(void) {
    #pragma clang diagnostic push
    #pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return (int)[CLLocationManager authorizationStatus];
    #pragma clang diagnostic pop
}

static nw_cw_snapshot_t nw_collect_corewlan(const char *target_iface) {
    nw_cw_snapshot_t out;
    memset(&out, 0, sizeof(out));
    out.security = -1;
    @autoreleasepool {
        out.location_status = nw_location_status();
        CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
        if (client == nil) {
            out.error_msg = strdup("CWWiFiClient.sharedWiFiClient returned nil");
            return out;
        }
        CWInterface *iface = nil;
        if (target_iface != NULL && target_iface[0] != '\0') {
            NSString *name = [NSString stringWithUTF8String:target_iface];
            iface = [client interfaceWithName:name];
        } else {
            iface = [client interface];
        }
        if (iface == nil) {
            out.error_msg = strdup("no matching CoreWLAN interface found");
            return out;
        }
        out.iface_name = nw_strdup_ns([iface interfaceName]);
        out.power_on = [iface powerOn] ? 1 : 0;
        out.service_active = [iface serviceActive] ? 1 : 0;
        out.ssid = nw_strdup_ns([iface ssid]);
        out.bssid = nw_strdup_ns([iface bssid]);
        out.rssi = (long)[iface rssiValue];
        out.noise = (long)[iface noiseMeasurement];
        out.tx_rate = [iface transmitRate];
        out.phy_mode = (long)[iface activePHYMode];

        CWChannel *ch = [iface wlanChannel];
        if (ch != nil) {
            out.channel_number = (long)[ch channelNumber];
            out.channel_band = (long)[ch channelBand];
            out.channel_width = (long)[ch channelWidth];
        }
        if (out.power_on && (out.service_active || out.rssi < 0 || out.channel_number > 0)) {
            out.associated = 1;
            CWSecurity sec = [iface security];
            if (sec != kCWSecurityUnknown) {
                out.security = (long)sec;
                out.has_security = 1;
            }
        }
    }
    return out;
}

static void nw_free_snapshot(nw_cw_snapshot_t *s) {
    if (s->iface_name) free(s->iface_name);
    if (s->ssid) free(s->ssid);
    if (s->bssid) free(s->bssid);
    if (s->error_msg) free(s->error_msg);
}

static char* nw_list_wlan_interfaces(void) {
    @autoreleasepool {
        NSArray<NSString *> *names = [CWWiFiClient interfaceNames];
        if (names == nil || [names count] == 0) {
            return NULL;
        }
        NSString *joined = [names componentsJoinedByString:@","];
        return nw_strdup_ns(joined);
    }
}

static int nw_scan_nearby(const char *target_iface, nw_cw_network_t **out_arr, int *out_len, char **out_err) {
    *out_arr = NULL;
    *out_len = 0;
    *out_err = NULL;
    @autoreleasepool {
        CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
        if (client == nil) {
            *out_err = strdup("CWWiFiClient unavailable");
            return -1;
        }
        CWInterface *iface = nil;
        if (target_iface != NULL && target_iface[0] != '\0') {
            iface = [client interfaceWithName:[NSString stringWithUTF8String:target_iface]];
        } else {
            iface = [client interface];
        }
        if (iface == nil) {
            *out_err = strdup("no CoreWLAN interface found");
            return -1;
        }
        NSError *err = nil;
        NSSet<CWNetwork *> *nets = [iface scanForNetworksWithName:nil error:&err];
        if (err != nil) {
            *out_err = nw_strdup_ns([err localizedDescription]);
            return -1;
        }
        if (nets == nil || [nets count] == 0) {
            return 0;
        }
        int count = (int)[nets count];
        nw_cw_network_t *arr = (nw_cw_network_t *)calloc((size_t)count, sizeof(nw_cw_network_t));
        int idx = 0;
        for (CWNetwork *net in nets) {
            arr[idx].ssid = nw_strdup_ns([net ssid]);
            arr[idx].bssid = nw_strdup_ns([net bssid]);
            arr[idx].rssi = (long)[net rssiValue];
            CWChannel *ch = [net wlanChannel];
            if (ch != nil) {
                arr[idx].channel_number = (long)[ch channelNumber];
                arr[idx].channel_band = (long)[ch channelBand];
                arr[idx].channel_width = (long)[ch channelWidth];
            }
            idx++;
        }
        *out_arr = arr;
        *out_len = idx;
        return 0;
    }
}

static void nw_free_networks(nw_cw_network_t *arr, int len) {
    if (!arr) return;
    for (int i = 0; i < len; i++) {
        if (arr[i].ssid) free(arr[i].ssid);
        if (arr[i].bssid) free(arr[i].bssid);
    }
    free(arr);
}
*/
import "C"
import (
	"context"
	"strings"
	"time"
	"unsafe"

	"github.com/Jamels/netwatch/internal/network"
)

const backendName = "CoreWLAN (native CGo)"

func collectCoreWLAN(_ context.Context, iface string) (network.WirelessMetrics, error) {
	var cIface *C.char
	if iface != "" {
		cIface = C.CString(iface)
		defer C.free(unsafe.Pointer(cIface))
	}
	raw := C.nw_collect_corewlan(cIface)
	defer C.nw_free_snapshot(&raw)

	snap := CoreWLANSnapshot{
		InterfaceName:  cStr(raw.iface_name),
		SSID:           cStr(raw.ssid),
		BSSID:          cStr(raw.bssid),
		Error:          cStr(raw.error_msg),
		PowerOn:        raw.power_on != 0,
		ServiceActive:  raw.service_active != 0,
		Associated:     raw.associated != 0,
		RSSI:           int(raw.rssi),
		Noise:          int(raw.noise),
		TransmitRate:   float64(raw.tx_rate),
		ChannelNumber:  int(raw.channel_number),
		ChannelBand:    int(raw.channel_band),
		ChannelWidth:   int(raw.channel_width),
		PHYMode:        int(raw.phy_mode),
		Security:       int(raw.security),
		HasSecurity:    raw.has_security != 0,
		LocationStatus: int(raw.location_status),
	}
	if snap.InterfaceName == "" {
		snap.InterfaceName = iface
	}
	ts := time.Now()
	wm := SnapshotToWirelessMetrics(snap, "corewlan", ts)
	if wm.Channel.Status.IsAvailable() && wm.Band.Status.IsAvailable() {
		if freq := ChannelToFreqMHz(wm.Channel.Value, wm.Band.Value); freq > 0 {
			wm.FrequencyMHz = network.OKInt(freq, "MHz", "corewlan", ts)
		}
	}
	return wm, nil
}

func scanNearbyCoreWLAN(_ context.Context, iface string) ([]network.NearbyAP, network.MetricStatus, string, error) {
	var cIface *C.char
	if iface != "" {
		cIface = C.CString(iface)
		defer C.free(unsafe.Pointer(cIface))
	}
	var arr *C.nw_cw_network_t
	var length C.int
	var cErr *C.char
	rc := C.nw_scan_nearby(cIface, &arr, &length, &cErr)
	defer C.nw_free_networks(arr, length)
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
	}
	if rc != 0 {
		msg := cStr(cErr)
		if strings.Contains(strings.ToLower(msg), "denied") || strings.Contains(strings.ToLower(msg), "location") {
			return nil, network.StatusPermissionDenied, msg, nil
		}
		return nil, network.StatusError, msg, nil
	}
	n := int(length)
	if n == 0 || arr == nil {
		return nil, network.StatusOK, "", nil
	}
	slice := unsafe.Slice(arr, n)
	out := make([]network.NearbyAP, 0, n)
	for _, item := range slice {
		band := cwBandString(int(item.channel_band))
		ch := int(item.channel_number)
		out = append(out, network.NearbyAP{
			SSID:            cStr(item.ssid),
			BSSID:           strings.ToLower(cStr(item.bssid)),
			RSSI:            int(item.rssi),
			Channel:         ch,
			Band:            band,
			FrequencyMHz:    ChannelToFreqMHz(ch, band),
			ChannelWidthMHz: cwWidthMHz(int(item.channel_width)),
		})
	}
	return out, network.StatusOK, "", nil
}

func listCoreWLANInterfaceNames() map[string]bool {
	out := map[string]bool{}
	raw := C.nw_list_wlan_interfaces()
	if raw == nil {
		return out
	}
	defer C.free(unsafe.Pointer(raw))
	for _, name := range strings.Split(C.GoString(raw), ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			out[name] = true
		}
	}
	return out
}

func cStr(p *C.char) string {
	if p == nil {
		return ""
	}
	return C.GoString(p)
}
