import tempfile

import pandas as pd
import streamlit as st

import plotly.express as px

from analyser import analyse_pcap
from detector import (detect_port_scan, detect_security_relevant_services,
                      detect_abnormal_icmp
                     )

st.set_page_config(
    page_title="Network Security Monitoring Dashboard",
    layout="wide"
)

st.sidebar.title("About")
st.sidebar.markdown(
    """
    A network security monitoring tool that analyzes PCAP files,
    identifies suspicious traffic patterns, and presents security
    findings through an interactive dashboard.
    """
)
st.sidebar.write("© Developed by Salif Jahangir")
st.sidebar.link_button("GitHub", "https://github.com/salifjahangir")

st.title("Network Traffic Security Monitoring Dashboard")

st.write(
    "Upload a PCAP file to analyse network traffic "
    "and detect potentially suspicious activity"
)

uploaded_file = st.file_uploader(
    "Upload a PCAP file",
    type=["pcap", "pcapng"]
)

if uploaded_file is not None:
    with tempfile.NamedTemporaryFile(delete=False) as temp_file:
        temp_file.write(uploaded_file.getbuffer())
        temp_path = temp_file.name
    
    packet_data = analyse_pcap(temp_path)
    packet_df = pd.DataFrame(packet_data)

    port_scan_alerts = detect_port_scan(packet_data)
    service_alerts = detect_security_relevant_services(packet_data)
    icmp_alerts = detect_abnormal_icmp(packet_data)

    all_alerts = (
        port_scan_alerts
        + service_alerts
        + icmp_alerts
    )

    st.success(
        f"Analysis complete: {len(packet_data)} IPv4 packets analysed."
    )

    # Generator expression for adding the total occurences of high severity packets.
    high_alerts = sum(1 for alert in all_alerts if alert["severity"]=="High")

    # Set to hold all the unique IP addresses in entire packet data
    unique_hosts = set()

    for packet in packet_data:
        unique_hosts.add(packet["source_ip"])
        unique_hosts.add(packet["destination_ip"])

    # Make 4 columns to hold 4 cards for metrics
    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Packets Analysed", len(packet_data))
    col2.metric("Alerts Generated", len(all_alerts))
    col3.metric("High Severity", high_alerts)
    col4.metric("Unique Hosts", len(unique_hosts))

    st.divider()

    if all_alerts:
        alerts_df = pd.DataFrame(all_alerts)

        st.subheader("Security Alerts")
        st.dataframe(alerts_df, use_container_width=True) 

        st.divider()

        left_col, right_col = st.columns(2)

        with left_col:
            # Bar chart for Alert types
            st.subheader("Alerts by type")
            alert_counts = alerts_df["alert_type"].value_counts()

            alert_chart = px.bar(
                x=alert_counts.index,
                y=alert_counts.values,
                color=alert_counts.index,
                labels={
                    "x": "Alert Type",
                    "y": "Number of Alerts"
                }
            )
            st.plotly_chart(alert_chart, use_container_width=True)

        with right_col:
            # Bar chart for Alert-generating source IPs
            st.subheader("Top Alert-Generating Source IPs")
            source_counts = alerts_df["source_ip"].value_counts()
            st.bar_chart(source_counts)

        st.divider()

    else:
        st.info("No security alerts were generated.")

    left_col, right_col = st.columns(2)

    with left_col:
        # Donut Chart for Protocol Distribution 
        st.subheader("Protcol Distribution")

        protocol_counts = packet_df["protocol"].value_counts()
        protocol_chart = px.pie(values=protocol_counts.values, names=protocol_counts.index, hole=0.4)
        st.plotly_chart(protocol_chart, use_container_width=True)

    with right_col:
        # Line Chart to represent network traffic over time
        st.subheader("Network Traffic Over Time")

        # Convert timestamps to datetime
        packet_df["datetime"] = pd.to_datetime(packet_df["timestamp"], unit="s")

        # Calculate the largest gap between consecutive packets
        largest_gap = packet_df["datetime"].sort_values().diff().max()

        # If a gap larger than 60 seconds exists, don't display the chart
        if largest_gap > pd.Timedelta(minutes=5):

            st.warning(
                "This PCAP contains multiple capture sessions separated by large "
                "time gaps. The traffic-over-time chart has been omitted because "
                "it would not accurately represent continuous network activity."
            )

        else:
            traffic_over_time = (
                packet_df
                .set_index("datetime")
                .resample("1s")
                .size()
            )
            st.line_chart(traffic_over_time)
    
    # Horizontal Bar Chart for Top Traffic Generating IPs
    st.header("Top Talkers")
    top_talkers = (packet_df["source_ip"].value_counts().head(10))

    top_talk_chart = px.bar(top_talkers, orientation='h',
                            title="Top 10 Source IP Addresses")
    
    top_talk_chart.update_layout(
    yaxis_title="Source IP Address",
    xaxis_title="Packet Count"
    )

    top_talk_chart.update_layout(
        yaxis={"categoryorder": "total ascending"}
    )
    st.plotly_chart(top_talk_chart, use_container_width=True)