# Databricks notebook source
# DBTITLE 1,Generate Synthetic CrowdStrike Data
from pyspark.sql import functions as F
from functools import reduce

# Read CrowdStrike sample data
raw_df = spark.read.json("/Volumes/promachworkshop_catalog/events/crowdstrike/crowdstrike-data-sample.json")
print(f"Source sample: {raw_df.count()} records, {len(raw_df.columns)} columns")

# Generate ~5000 synthetic records by creating 18 time-shifted copies
# Each copy gets a random day offset (spread over 30 days) and new unique IDs
dfs = [raw_df.withColumn("_copy_id", F.lit(0))]

for i in range(1, 19):
    offset_sec = i * 86400 + (i * 3947 % 86400)  # deterministic spread over 30 days
    offset_ms = offset_sec * 1000
    copy_df = raw_df \
        .withColumn("_copy_id", F.lit(i)) \
        .withColumn("timestamp",
            F.when(
                F.col("timestamp").rlike(r"^\d+$"),  # only offset numeric timestamps
                (F.col("timestamp").cast("long") + F.lit(offset_ms)).cast("string")
            ).otherwise(F.col("timestamp"))
        ) \
        .withColumn("ContextTimeStamp",
            F.when(
                F.col("ContextTimeStamp").rlike(r"^[\d.]+$"),  # only offset numeric
                (F.col("ContextTimeStamp").cast("double") + F.lit(offset_sec)).cast("string")
            ).otherwise(F.col("ContextTimeStamp"))
        ) \
        .withColumn("id", F.expr("uuid()"))
    dfs.append(copy_df)

synthetic_df = reduce(lambda a, b: a.unionByName(b, allowMissingColumns=True), dfs)

# Randomize identifiers: aid, aip (source IP)
synthetic_df = synthetic_df \
    .withColumn("aid",
        F.when(F.col("aid").isNotNull(), F.expr("uuid()")).otherwise(F.col("aid"))
    ) \
    .withColumn("aip",
        F.when(F.col("aip").isNotNull(),
            F.concat_ws(".",
                (F.floor(F.rand(42) * 223) + F.lit(1)).cast("string"),
                F.floor(F.rand(43) * 256).cast("string"),
                F.floor(F.rand(44) * 256).cast("string"),
                (F.floor(F.rand(45) * 254) + F.lit(1)).cast("string")
            )
        ).otherwise(F.col("aip"))
    ) \
    .drop("_copy_id")

# Write synthetic data as bronze table (serves as cache + persistence)
synthetic_df.write.format("delta").mode("overwrite").saveAsTable(
    "promachworkshop_catalog.events.crowdstrike_raw_events"
)
print("Bronze table written: promachworkshop_catalog.events.crowdstrike_raw_events")

# Verify
bronze_df = spark.table("promachworkshop_catalog.events.crowdstrike_raw_events")
print(f"Synthetic dataset: {bronze_df.count()} records")
print("\nEvent type distribution:")
display(bronze_df.groupBy("event_simpleName").count().orderBy(F.desc("count")))


# COMMAND ----------

# DBTITLE 1,OCSF Network Activity (Class 4001) Gold Table
# OCSF Network Activity - Class UID 4001
# Maps: NetworkConnectIP4, NetworkConnectIP6, NetworkReceiveAcceptIP4, NetworkReceiveAcceptIP6,
#        NetworkListenIP4, RawBindIP4, RawBindIP6

from pyspark.sql import functions as F

bronze = spark.table("promachworkshop_catalog.events.crowdstrike_raw_events")

network_events = [
    "NetworkConnectIP4", "NetworkConnectIP6",
    "NetworkReceiveAcceptIP4", "NetworkReceiveAcceptIP6",
    "NetworkListenIP4", "RawBindIP4", "RawBindIP6"
]

# Map CrowdStrike event names to OCSF activity IDs
# 1=Connect, 2=Listen, 3=Receive, 6=Bind
activity_map = {
    "NetworkConnectIP4": 1, "NetworkConnectIP6": 1,
    "NetworkReceiveAcceptIP4": 3, "NetworkReceiveAcceptIP6": 3,
    "NetworkListenIP4": 2,
    "RawBindIP4": 6, "RawBindIP6": 6
}

# Map direction: 0=Unknown, 1=Inbound, 2=Outbound
network_df = bronze.filter(F.col("event_simpleName").isin(network_events))

ocsf_network = network_df.select(
    # OCSF Base Event fields
    F.lit(4001).alias("class_uid"),
    F.lit("Network Activity").alias("class_name"),
    F.lit(1).alias("category_uid"),  # Network Activity category
    F.lit("Network Activity").alias("category_name"),
    F.lit(99).alias("severity_id"),  # Unknown (not in source)
    F.lit("Unknown").alias("severity"),
    F.col("id").alias("metadata_uid"),
    F.lit("1.1.0").alias("metadata_version"),
    F.lit("CrowdStrike Falcon").alias("metadata_product_name"),
    F.lit("CrowdStrike").alias("metadata_product_vendor"),
    
    # Activity mapping
    F.when(F.col("event_simpleName").isin("NetworkConnectIP4", "NetworkConnectIP6"), F.lit(1))
     .when(F.col("event_simpleName") == "NetworkListenIP4", F.lit(2))
     .when(F.col("event_simpleName").isin("NetworkReceiveAcceptIP4", "NetworkReceiveAcceptIP6"), F.lit(3))
     .when(F.col("event_simpleName").isin("RawBindIP4", "RawBindIP6"), F.lit(6))
     .otherwise(F.lit(0)).alias("activity_id"),
    F.when(F.col("event_simpleName").isin("NetworkConnectIP4", "NetworkConnectIP6"), F.lit("Connect"))
     .when(F.col("event_simpleName") == "NetworkListenIP4", F.lit("Listen"))
     .when(F.col("event_simpleName").isin("NetworkReceiveAcceptIP4", "NetworkReceiveAcceptIP6"), F.lit("Receive"))
     .when(F.col("event_simpleName").isin("RawBindIP4", "RawBindIP6"), F.lit("Bind"))
     .otherwise(F.lit("Unknown")).alias("activity_name"),
    
    # Timestamp
    F.when(F.col("timestamp").rlike(r"^\d+$"),
           F.from_unixtime(F.col("timestamp").cast("long") / 1000)
    ).otherwise(F.col("timestamp")).alias("time"),
    
    # Connection info
    F.when(F.col("ConnectionDirection") == "1", F.lit(1))
     .when(F.col("ConnectionDirection") == "0", F.lit(2))
     .otherwise(F.lit(0)).alias("direction_id"),
    F.col("Protocol").cast("int").alias("protocol_id"),
    
    # Source endpoint
    F.col("aip").alias("src_endpoint_ip"),
    F.col("LocalPort").cast("int").alias("src_endpoint_port"),
    
    # Destination endpoint
    F.coalesce(F.col("RemoteAddressIP4"), F.col("RemoteAddressIP6")).alias("dst_endpoint_ip"),
    F.col("RemotePort").cast("int").alias("dst_endpoint_port"),
    
    # Device info
    F.col("aid").alias("device_agent_id"),
    F.col("cid").alias("device_org_uid"),
    F.col("event_platform").alias("device_os_name"),
    F.col("ConfigBuild").alias("device_agent_version"),
    
    # Raw event reference
    F.col("event_simpleName").alias("unmapped_event_name"),
    F.col("ContextProcessId").alias("process_uid")
)

ocsf_network.write.format("delta").mode("overwrite").saveAsTable(
    "promachworkshop_catalog.events.ocsf_network_activity"
)
print(f"OCSF Network Activity gold table: {ocsf_network.count()} records")
display(ocsf_network.limit(5))

# COMMAND ----------

# DBTITLE 1,OCSF DNS Activity (Class 4003) Gold Table
# OCSF DNS Activity - Class UID 4003
# Maps: DnsRequest events

dns_df = bronze.filter(F.col("event_simpleName") == "DnsRequest")

ocsf_dns = dns_df.select(
    # OCSF Base Event fields
    F.lit(4003).alias("class_uid"),
    F.lit("DNS Activity").alias("class_name"),
    F.lit(1).alias("category_uid"),
    F.lit("Network Activity").alias("category_name"),
    F.lit(1).alias("activity_id"),  # 1 = Query
    F.lit("Query").alias("activity_name"),
    F.lit(99).alias("severity_id"),
    F.lit("Unknown").alias("severity"),
    F.col("id").alias("metadata_uid"),
    F.lit("1.1.0").alias("metadata_version"),
    F.lit("CrowdStrike Falcon").alias("metadata_product_name"),
    F.lit("CrowdStrike").alias("metadata_product_vendor"),
    
    # Timestamp
    F.when(F.col("timestamp").rlike(r"^\d+$"),
           F.from_unixtime(F.col("timestamp").cast("long") / 1000)
    ).otherwise(F.col("timestamp")).alias("time"),
    
    # DNS query details
    F.col("DomainName").alias("query_hostname"),
    F.col("scores").alias("query_type"),  # RequestType not available, use scores
    F.lit("IN").alias("query_class"),
    
    # Source endpoint (requesting device)
    F.col("aip").alias("src_endpoint_ip"),
    
    # Device info
    F.col("aid").alias("device_agent_id"),
    F.col("cid").alias("device_org_uid"),
    F.col("event_platform").alias("device_os_name"),
    F.col("ConfigBuild").alias("device_agent_version"),
    
    # Process context
    F.col("ContextProcessId").alias("process_uid"),
    
    # Raw event reference
    F.col("event_simpleName").alias("unmapped_event_name")
)

ocsf_dns.write.format("delta").mode("overwrite").saveAsTable(
    "promachworkshop_catalog.events.ocsf_dns_activity"
)
print(f"OCSF DNS Activity gold table: {ocsf_dns.count()} records")
display(ocsf_dns.limit(5))

# COMMAND ----------

# DBTITLE 1,OCSF Process Activity (Class 1007) Gold Table
# OCSF Process Activity - Class UID 1007
# Maps: ProcessRollup2, SyntheticProcessRollup2, EndOfProcess

process_events = ["ProcessRollup2", "SyntheticProcessRollup2", "EndOfProcess", "ProcessRollup2Stats"]
process_df = bronze.filter(F.col("event_simpleName").isin(process_events))

ocsf_process = process_df.select(
    # OCSF Base Event fields
    F.lit(1007).alias("class_uid"),
    F.lit("Process Activity").alias("class_name"),
    F.lit(1).alias("category_uid"),
    F.lit("System Activity").alias("category_name"),
    
    # Activity: 1=Launch, 2=Terminate, 99=Other
    F.when(F.col("event_simpleName").isin("ProcessRollup2", "SyntheticProcessRollup2"), F.lit(1))
     .when(F.col("event_simpleName") == "EndOfProcess", F.lit(2))
     .otherwise(F.lit(99)).alias("activity_id"),
    F.when(F.col("event_simpleName").isin("ProcessRollup2", "SyntheticProcessRollup2"), F.lit("Launch"))
     .when(F.col("event_simpleName") == "EndOfProcess", F.lit("Terminate"))
     .otherwise(F.lit("Other")).alias("activity_name"),
    
    F.lit(99).alias("severity_id"),
    F.lit("Unknown").alias("severity"),
    F.col("id").alias("metadata_uid"),
    F.lit("1.1.0").alias("metadata_version"),
    F.lit("CrowdStrike Falcon").alias("metadata_product_name"),
    F.lit("CrowdStrike").alias("metadata_product_vendor"),
    
    # Timestamp
    F.when(F.col("timestamp").rlike(r"^\d+$"),
           F.from_unixtime(F.col("timestamp").cast("long") / 1000)
    ).otherwise(F.col("timestamp")).alias("time"),
    
    # Process details
    F.col("TargetProcessId").alias("process_uid"),
    F.col("RawProcessId").cast("long").alias("process_pid"),
    F.col("ImageFileName").alias("process_file_path"),
    F.col("CommandLine").alias("process_cmd_line"),
    F.col("SHA256HashData").alias("process_file_hash_sha256"),
    F.col("MD5HashData").alias("process_file_hash_md5"),
    F.col("UID").alias("process_user_uid"),
    
    # Parent process
    F.col("ParentProcessId").alias("parent_process_uid"),
    F.col("ParentBaseFileName").alias("parent_process_name"),
    
    # Process start/end time
    F.when(F.col("ProcessStartTime").rlike(r"^[\d.]+$"),
           F.from_unixtime(F.col("ProcessStartTime").cast("double").cast("long"))
    ).alias("process_created_time"),
    
    # Device info
    F.col("aip").alias("device_ip"),
    F.col("aid").alias("device_agent_id"),
    F.col("cid").alias("device_org_uid"),
    F.col("event_platform").alias("device_os_name"),
    F.col("ConfigBuild").alias("device_agent_version"),
    
    # Raw event reference
    F.col("event_simpleName").alias("unmapped_event_name")
)

ocsf_process.write.format("delta").mode("overwrite").saveAsTable(
    "promachworkshop_catalog.events.ocsf_process_activity"
)
print(f"OCSF Process Activity gold table: {ocsf_process.count()} records")
display(ocsf_process.limit(5))

# COMMAND ----------

# DBTITLE 1,OCSF File Activity (Class 1001) Gold Table
# OCSF File Activity - Class UID 1001
# Maps: GzipFileWritten, TiffFileWritten, NewExecutableWritten, DirectoryCreate

file_events = ["GzipFileWritten", "TiffFileWritten", "NewExecutableWritten", "DirectoryCreate"]
file_df = bronze.filter(F.col("event_simpleName").isin(file_events))

ocsf_file = file_df.select(
    # OCSF Base Event fields
    F.lit(1001).alias("class_uid"),
    F.lit("File Activity").alias("class_name"),
    F.lit(1).alias("category_uid"),
    F.lit("System Activity").alias("category_name"),
    
    # Activity: 1=Create, 2=Read, 3=Update, 4=Delete, 5=Rename
    F.when(F.col("event_simpleName") == "DirectoryCreate", F.lit(1))
     .when(F.col("event_simpleName").isin("GzipFileWritten", "TiffFileWritten", "NewExecutableWritten"), F.lit(1))
     .otherwise(F.lit(99)).alias("activity_id"),
    F.when(F.col("event_simpleName") == "DirectoryCreate", F.lit("Create"))
     .when(F.col("event_simpleName").isin("GzipFileWritten", "TiffFileWritten", "NewExecutableWritten"), F.lit("Create"))
     .otherwise(F.lit("Other")).alias("activity_name"),
    
    F.lit(99).alias("severity_id"),
    F.lit("Unknown").alias("severity"),
    F.col("id").alias("metadata_uid"),
    F.lit("1.1.0").alias("metadata_version"),
    F.lit("CrowdStrike Falcon").alias("metadata_product_name"),
    F.lit("CrowdStrike").alias("metadata_product_vendor"),
    
    # Timestamp
    F.when(F.col("timestamp").rlike(r"^\d+$"),
           F.from_unixtime(F.col("timestamp").cast("long") / 1000)
    ).otherwise(F.col("timestamp")).alias("time"),
    
    # File details
    F.col("TargetFileName").alias("file_name"),
    F.col("SHA256HashData").alias("file_hash_sha256"),
    F.col("MD5HashData").alias("file_hash_md5"),
    
    # File type classification
    F.when(F.col("event_simpleName") == "GzipFileWritten", F.lit("Archive"))
     .when(F.col("event_simpleName") == "TiffFileWritten", F.lit("Image"))
     .when(F.col("event_simpleName") == "NewExecutableWritten", F.lit("Executable"))
     .when(F.col("event_simpleName") == "DirectoryCreate", F.lit("Directory"))
     .otherwise(F.lit("Unknown")).alias("file_type"),
    
    # Process actor context
    F.col("ContextProcessId").alias("actor_process_uid"),
    
    # Device info
    F.col("aip").alias("device_ip"),
    F.col("aid").alias("device_agent_id"),
    F.col("cid").alias("device_org_uid"),
    F.col("event_platform").alias("device_os_name"),
    F.col("ConfigBuild").alias("device_agent_version"),
    
    # Raw event reference
    F.col("event_simpleName").alias("unmapped_event_name")
)

ocsf_file.write.format("delta").mode("overwrite").saveAsTable(
    "promachworkshop_catalog.events.ocsf_file_activity"
)
print(f"OCSF File Activity gold table: {ocsf_file.count()} records")
display(ocsf_file.limit(5))