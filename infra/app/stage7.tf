# Stage 7: fourth parties, software signatures, CT ingestion and scale (R5).
#
# Observations are partitioned by day (migration 0020); "admin partitions
# run" keeps seven days of partitions ahead, rolls each day up, and detaches
# and drops raw days past 90 once rolled up. It runs daily from the admin
# task, and the worker's hourly freshness job reports the partitions' health.
#
# A read replica for the portfolio-wide views is optional
# (stage7.read_replica in config.json): the views move to it when, for a
# week, their 95th-percentile latency passes 2 seconds or the primary's CPU
# passes 60% at the daily peak (docs/runbooks/fourth-parties.md). The web
# service then reads it through PQR_DB_REPLICA_HOST and shows its lag.
#
# Alarms: the observation partitions, freshness by probe region, the
# fourth-party classifier, and direct CT ingestion's bandwidth, errors,
# backlog and shadow comparison. The provider-ranges reference job joins the
# reference-data alarms (alarms.tf).

locals {
  stage7 = merge({
    read_replica   = false
    replica_class  = "db.t4g.medium"
    db_max_storage = 200
  }, lookup(local.cfg, "stage7", {}))

  stage7_env = {
    web = local.stage7.read_replica ? { PQR_DB_REPLICA_HOST = aws_db_instance.replica[0].address } : {}
  }

  admin_defined = local.fc_images["admin"] != ""
}

# ---------------------------------------------------------------- read replica

resource "aws_db_instance" "replica" {
  count                               = local.stage7.read_replica ? 1 : 0
  identifier                          = "pqr-read"
  replicate_source_db                 = aws_db_instance.this.identifier
  instance_class                      = local.stage7.replica_class
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.app_data.arn
  max_allocated_storage               = local.stage7.db_max_storage
  vpc_security_group_ids              = [aws_security_group.db.id]
  parameter_group_name                = aws_db_parameter_group.this.name
  publicly_accessible                 = false
  multi_az                            = false # a reader: the primary is the one in two zones
  backup_retention_period             = 1     # the primary keeps 14 days and the second region's copy
  copy_tags_to_snapshot               = true
  deletion_protection                 = true # turned off by hand before the replica is removed (docs/runbooks/fourth-parties.md)
  skip_final_snapshot                 = true
  auto_minor_version_upgrade          = true
  iam_database_authentication_enabled = true
  enabled_cloudwatch_logs_exports     = ["postgresql", "upgrade"]
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = aws_kms_key.app_data.arn
  monitoring_interval                 = 60
  monitoring_role_arn                 = aws_iam_role.rds_monitoring.arn
}

resource "aws_cloudwatch_metric_alarm" "replica_lag" {
  count               = local.stage7.read_replica ? 1 : 0
  alarm_name          = "read-replica-lag-over-5-minutes"
  alarm_description   = "The read replica is more than five minutes behind for 15 minutes; the views show the lag (docs/runbooks/fourth-parties.md)"
  namespace           = "AWS/RDS"
  metric_name         = "ReplicaLag"
  dimensions          = { DBInstanceIdentifier = aws_db_instance.replica[0].identifier }
  statistic           = "Minimum"
  period              = 300
  evaluation_periods  = 3
  threshold           = 300
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.info.arn]
}

# The replica check (plan, "Read replica"): the primary's CPU above 60% at
# the daily peak is one of the two triggers for moving the views.
resource "aws_cloudwatch_metric_alarm" "replica_check" {
  alarm_name          = "database-cpu-over-60-replica-check"
  alarm_description   = "Database CPU above 60% for an hour: count the day toward moving the portfolio views to a read replica (docs/runbooks/fourth-parties.md)"
  namespace           = "AWS/RDS"
  metric_name         = "CPUUtilization"
  dimensions          = { DBInstanceIdentifier = aws_db_instance.this.identifier }
  statistic           = "Average"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 60
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.info.arn]
}

# ---------------------------------------------------------------- partitions

resource "aws_iam_role_policy" "scheduler_admin" {
  count = local.admin_defined ? 1 : 0
  name  = "run-admin"
  role  = aws_iam_role.scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "ecs:RunTask"
        Resource  = aws_ecs_task_definition.freecheck["admin"].arn_without_revision
        Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.app.arn } }
      },
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = [aws_iam_role.execution.arn, aws_iam_role.freecheck["admin"].arn]
      },
    ]
  })
}

# Daily at 04:23 UTC, away from the 06:00 reference-data run: create ahead,
# roll up, then detach and drop (docs/runbooks/partitions.md).
resource "aws_scheduler_schedule" "partitions" {
  count               = local.admin_defined ? 1 : 0
  name                = "observation-partitions"
  schedule_expression = "cron(23 4 * * ? *)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.app.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ containerOverrides = [{ name = "admin", command = ["partitions", "run"] }] })

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.freecheck["admin"].arn_without_revision
      launch_type         = "FARGATE"

      network_configuration {
        subnets          = aws_subnet.private[*].id
        security_groups  = [aws_security_group.freecheck["admin"].id]
        assign_public_ip = false
      }
    }

    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}

# ---------------------------------------------------------------- alarms

locals {
  stage7_alarms = {
    # Partitions: fewer than three days ready ahead means two daily runs have
    # failed; a held day means an old day's rollup is missing, so it is kept.
    observation-days-ahead = { metric = "ObservationDaysAhead", stat = "Minimum", period = 3600, periods = 1, threshold = 3, op = "LessThanThreshold", missing = "breaching", topic = "ops", about = "Fewer than three days of observation partitions ahead: run admin partitions run (docs/runbooks/partitions.md)" }
    observation-day-held   = { metric = "ObservationDaysHeld", stat = "Maximum", period = 3600, periods = 2, threshold = 0, op = "GreaterThanThreshold", missing = "notBreaching", topic = "ops", about = "An observation day past 90 days is held without its rollup (docs/runbooks/partitions.md)" }
    # The classifier runs hourly and reports every run.
    fourth-parties-stopped = { metric = "FourthPartySubjectsClassified", stat = "SampleCount", period = 3600, periods = 3, threshold = 1, op = "LessThanThreshold", missing = "breaching", topic = "info", about = "The fourth-party classifier has not run for three hours (docs/runbooks/fourth-parties.md)" }
    # CT ingestion, once on: 10 TB a month is about 333 GB a day.
    ct-bandwidth  = { metric = "CTBytes", stat = "Sum", period = 86400, periods = 1, threshold = 333000000000, op = "GreaterThanThreshold", missing = "notBreaching", topic = "info", about = "CT ingestion read more than 333 GB in a day, the 10 TB a month budget (docs/runbooks/ct-ingestion.md)" }
    ct-log-errors = { metric = "CTLogErrors", stat = "Minimum", period = 300, periods = 6, threshold = 0, op = "GreaterThanThreshold", missing = "notBreaching", topic = "ops", about = "A CT log has failed on every run for 30 minutes (docs/runbooks/ct-ingestion.md)" }
    ct-backlog    = { metric = "CTLagEntries", stat = "Minimum", period = 3600, periods = 3, threshold = 2000000, op = "GreaterThanThreshold", missing = "notBreaching", topic = "info", about = "CT ingestion more than two million entries behind for three hours (docs/runbooks/ct-ingestion.md)" }
    ct-missing    = { metric = "CTCompareMissing", stat = "Maximum", period = 86400, periods = 1, threshold = 0, op = "GreaterThanThreshold", missing = "notBreaching", topic = "info", about = "The shadow comparison found hostnames the API found and ingestion did not (docs/runbooks/ct-ingestion.md)" }
  }
}

resource "aws_cloudwatch_metric_alarm" "stage7" {
  for_each            = local.stage7_alarms
  alarm_name          = each.key
  alarm_description   = each.value.about
  namespace           = "PQR/FreeCheck"
  metric_name         = each.value.metric
  statistic           = each.value.stat
  period              = each.value.period
  evaluation_periods  = each.value.periods
  threshold           = each.value.threshold
  comparison_operator = each.value.op
  treat_missing_data  = each.value.missing
  alarm_actions       = [each.value.topic == "ops" ? aws_sns_topic.ops.arn : aws_sns_topic.info.arn]
}

# Freshness by probe region (plan, "The load at month 24"): every region
# probes every TLS endpoint daily, so each is held to the objective on its
# own. A region this stack does not plan for reports nothing.
resource "aws_cloudwatch_metric_alarm" "region_freshness" {
  for_each            = local.probe_regs
  alarm_name          = "freshness-below-99-5-${each.key}"
  alarm_description   = "Fewer than 99.5% of TLS endpoints observed from ${each.value} within 26 hours for three hours (docs/runbooks/availability.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "RegionObservedWithin26hPercent"
  dimensions          = { Region = each.value }
  statistic           = "Minimum"
  period              = 3600
  evaluation_periods  = 3
  threshold           = 99.5
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

# The month-24 measures (plan, "Month-24 measures and the funding
# decision"): the month just ended is recorded on the 1st, from the fixed
# queries; customers and ARR are added by hand from the billing export
# (docs/runbooks/measures.md).
resource "aws_scheduler_schedule" "measures" {
  count               = local.admin_defined ? 1 : 0
  name                = "measures"
  schedule_expression = "cron(7 0 1 * ? *)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.app.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ containerOverrides = [{ name = "admin", command = ["measures", "record", "-by", "scheduler"] }] })

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.freecheck["admin"].arn_without_revision
      launch_type         = "FARGATE"

      network_configuration {
        subnets          = aws_subnet.private[*].id
        security_groups  = [aws_security_group.freecheck["admin"].id]
        assign_public_ip = false
      }
    }

    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}
