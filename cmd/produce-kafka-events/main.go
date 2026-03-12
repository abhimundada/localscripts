package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/segmentio/kafka-go"
)

// Set the event here (header#body). Header: comma-separated key:value. Body: payload (e.g. JSON).
var event = `
db_connector_id:fe650b96-1feb-4c21-a564-3fe7ca9e7811,db_device_type:firewall,db_device_vendor:palo_alto_networks,db_edge_id:,db_edge_ts:1773224280000,db_event_id:9a84f3d7-06e7-46c3-9f80-a8d4b10b7ea3,db_event_source_id:99419045-d3c5-4da1-b87f-5ce8c73019c9,db_fleet_id:e7cc1a80-1ee5-4b9e-8a5d-24aa73a51432,db_log_type:syslog,db_pipeline_done:GTW,NORM_SLG,VC,db_pipeline_id:09487bd2-dddc-4269-9753-e1047fbc8dc0,db_pipeline_next:V1;09487bd2-dddc-4269-9753-e1047fbc8dc0:DEST_splunkhec:767a8a63-080b-4745-8c6d-71021b26d68d,RAW,db_raw_bytes:784,db_source_name:panorama-2,db_tenant_id:aa4fbc44-2c32-49be-9eae-971ce476346c,destination_id:767a8a63-080b-4745-8c6d-71021b26d68d,rule_id:all-pass-rule-publish-to-primary#{"bytesin":138,"bytesout":541,"customnumber1":7574878002608008082,"customnumber10":1,"customnumber13":581,"customnumber14":1091,"customnumber15":1300,"customnumber16":0,"customnumber17":0,"customnumber18":0,"customnumber19":0,"customnumber2":679,"customnumber3":7,"customnumber5":5,"customnumber6":2,"customnumber7":0,"customstring13":"aged-out","customstring2":"end","customstring23":"MPLS","customstring24":"P2P_Transit","customstring25":"0x8000000000000000","customstring28":"TRAFFIC","customstring34":"Meridian Log Forwarding","customstring50":"025309001110","customstring53":"from-policy","customstring54":"2026-03-11T06:18:45.832-04:00","customstring57":"used-by-malware,able-to-transfer-file,has-known-vulnerability,tunnel-other-application,pervasive-use","customstring62":"N/A","customstring66":"vsys1","customstring76":"2ed90686-d81d-4e67-aab3-afc725310a1d","customstring79":"0","db_connector_id":"fe650b96-1feb-4c21-a564-3fe7ca9e7811","db_device_type":"firewall","db_device_vendor":"palo_alto_networks","db_edge_ts":1773224280000,"db_event_id":"9a84f3d7-06e7-46c3-9f80-a8d4b10b7ea3","db_event_source_id":"99419045-d3c5-4da1-b87f-5ce8c73019c9","db_fleet_id":"e7cc1a80-1ee5-4b9e-8a5d-24aa73a51432","db_log_type":"syslog","db_parser_timestamp":1773224327751,"db_sender_address":"10.110.30.4","db_source_name":"panorama-2","db_tenant_id":"aa4fbc44-2c32-49be-9eae-971ce476346c","destinationaddress":"54.164.134.199","destinationhostnamecountry":"United States","destinationport":443,"destinationtranslatedaddress":"0.0.0.0","destinationtranslatedport":0,"deviceaction":"allow","devicecustomstring3":"ssl","deviceeventcategory":"any","devicehostname":"TR1FW02A","deviceinboundinterface":"ae2.305","deviceoutboundinterface":"ae3.3500","eventtime":1773209925000,"ipaddress":"10.120.5.12","publishedtime":1773209925000,"rawevent":"<14>Mar 11 06:18:45 isp10.meridiancu.ca 1,2026/03/11 06:18:45,025309001110,TRAFFIC,end,2817,2026/03/11 06:18:45,10.120.5.12,54.164.134.199,0.0.0.0,0.0.0.0,Clients to Intune URLs,,,ssl,vsys1,MPLS,P2P_Transit,ae2.305,ae3.3500,Meridian Log Forwarding,2026/03/11 06:18:45,910509,1,56312,443,0,0,0x1000019,tcp,allow,679,541,138,7,2026/03/11 06:18:31,0,any,,7574878002608008082,0x8000000000000000,10.0.0.0-10.255.255.255,United States,,5,2,aged-out,581,1091,1300,0,,TR1FW02A,from-policy,,,0,,0,,N/A,0,0,0,0,2ed90686-d81d-4e67-aab3-afc725310a1d,0,0,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,2026-03-11T06:18:45.832-04:00,,,encrypted-tunnel,networking,browser-based,4,\"used-by-malware,able-to-transfer-file,has-known-vulnerability,tunnel-other-application,pervasive-use\",,ssl,no,no,0,NonProxyTraffic,","receivedtime":1773209925000,"resourcecustomfield4":"0","rulename":"Clients to Intune URLs","sessionid":"910509","sourceaddress":"10.120.5.12","sourcehostnamecountry":"10.0.0.0-10.255.255.255","sourceport":56312,"starttime":1773209911000,"transactionstring2":"4","translatedipaddress":"0.0.0.0","translatedport":0,"transportprotocol":"tcp","u_customfield10":"browser-based","u_customfield11":"ssl","u_customfield12":"no","u_customfield13":"no","u_customfield14":"0","u_customfield18":"0x1000019","u_customfield3":"0","u_customfield4":"0","u_customfield5":"0","u_customfield8":"encrypted-tunnel","u_customfield9":"networking"}
`

// parseHeaders parses "key1:value1,key2:value2,...". Values may contain commas and colons;
// a segment without ":" is treated as continuation of the previous value (comma-joined).
func parseHeaders(headerLine string) []kafka.Header {
	var headers []kafka.Header
	segments := strings.Split(headerLine, ",")
	for _, p := range segments {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		idx := strings.Index(p, ":")
		if idx < 0 {
			// No colon: continuation of previous value
			if len(headers) > 0 {
				headers[len(headers)-1].Value = append(headers[len(headers)-1].Value, ',')
				headers[len(headers)-1].Value = append(headers[len(headers)-1].Value, []byte(p)...)
			}
			continue
		}
		key := strings.TrimSpace(p[:idx])
		value := strings.TrimSpace(p[idx+1:])
		headers = append(headers, kafka.Header{Key: key, Value: []byte(value)})
	}
	return headers
}

func sendEvent(event string) error {
	event = strings.TrimSpace(event)
	idx := strings.Index(event, "#")
	if idx < 0 {
		return fmt.Errorf("invalid event format: header and body must be separated by '#'")
	}
	headerLine := strings.TrimSpace(event[:idx])
	body := strings.TrimSpace(event[idx+1:])
	if headerLine == "" || body == "" {
		return fmt.Errorf("invalid event format: need non-empty header and body")
	}

	headers := parseHeaders(headerLine)

	broker := os.Getenv("KAFKA_BROKER")
	if broker == "" {
		broker = "localhost:9092"
	}
	topic := os.Getenv("KAFKA_TOPIC")
	if topic == "" {
		//topic = "db.management.change.flag"
		topic = "db.destination.splunkhecv2.0"
	}

	writer := kafka.Writer{
		Addr:     kafka.TCP(broker),
		Topic:    topic,
		Balancer: &kafka.LeastBytes{},
	}

	msg := kafka.Message{
		Headers: headers,
		Value:   []byte(body),
		Time:    time.Now(),
	}

	err := writer.WriteMessages(context.Background(), msg)
	if err != nil {
		return err
	}

	return writer.Close()
}

func main() {
	ev := strings.TrimSpace(event)
	if ev == "" {
		fmt.Fprintln(os.Stderr, "set the event variable in code")
		os.Exit(1)
	}
	if err := sendEvent(ev); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Message sent")
}
