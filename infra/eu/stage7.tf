# Stage 7 in the EU stack: the daily observation-partition maintenance from
# the admin task, and the same alarms as the US stack's (the worker reports
# the same metrics here, in this region): partitions, freshness by probe
# region, the fourth-party classifier, and direct CT ingestion once on.

locals {
  eu_admin_defined = local.svc_images["admin"] != ""

  eu_stage7_alarms = {
    observation-days-ahead = { metric = "ObservationDaysAhead", stat = "Minimum", period = 3600, periods = 1, threshold = 3, op = "LessThanThreshold", missing = "breaching", topic = "ops", about = "EU: fewer than three days of observation partitions ahead (docs/runbooks/partitions.md)" }
    observation-day-held   = { metric = "ObservationDaysHeld", stat = "Maximum", period = 3600, periods = 2, threshold = 0, op = "GreaterThanThreshold", missing = "notBreaching", topic = "ops", about = "EU: an observation day past 90 days is held without its rollup (docs/runbooks/partitions.md)" }
    fourth-parties-stopped = { metric = "FourthPartySubjectsClassified", stat = "SampleCount", period = 3600, periods = 3, threshold = 1, op = "LessThanThreshold", missing = "breaching", topic = "info", about = "EU: the fourth-party classifier has not run for three hours (docs/runbooks/fourth-parties.md)" }
    ct-bandwidth           = { metric = "CTBytes", stat = "Sum", period = 86400, periods = 1, threshold = 333000000000, op = "GreaterThanThreshold", missing = "notBreaching", topic = "info", about = "EU: CT ingestion read more than 333 GB in a day (docs/runbooks/ct-ingestion.md)" }
    ct-log-errors          = { metric = "CTLogErrors", stat = "Minimum", period = 300, periods = 6, threshold = 0, op = "GreaterThanThreshold", missing = "notBreaching", topic = "ops", about = "EU: a CT log has failed on every run for 30 minutes (docs/runbooks/ct-ingestion.md)" }
    ct-backlog             = { metric = "CTLagEntries", stat = "Minimum", period = 3600, periods = 3, threshold = 2000000, op = "GreaterThanThreshold", missing = "notBreaching", topic = "info", about = "EU: CT ingestion more than two million entries behind for three hours (docs/runbooks/ct-ingestion.md)" }
    ct-missing             = { metric = "CTCompareMissing", stat = "Maximum", period = 86400, periods = 1, threshold = 0, op = "GreaterThanThreshold", missing = "notBreaching", topic = "info", about = "EU: the shadow comparison found hostnames the API found and ingestion did not (docs/runbooks/ct-ingestion.md)" }
  }
}

resource "aws_iam_role_policy" "scheduler_admin" {
  count = local.eu_admin_defined ? 1 : 0
  name  = "run-admin"
  role  = aws_iam_role.scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "ecs:RunTask"
        Resource  = aws_ecs_task_definition.service["admin"].arn_without_revision
        Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.app.arn } }
      },
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = [aws_iam_role.execution.arn, aws_iam_role.service["admin"].arn]
      },
    ]
  })
}

# Daily at 04:29 UTC (docs/runbooks/partitions.md).
resource "aws_scheduler_schedule" "partitions" {
  count               = local.eu_admin_defined ? 1 : 0
  name                = "observation-partitions-eu"
  schedule_expression = "cron(29 4 * * ? *)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.app.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ containerOverrides = [{ name = "admin", command = ["partitions", "run"] }] })

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.service["admin"].arn_without_revision
      launch_type         = "FARGATE"

      network_configuration {
        subnets          = aws_subnet.private[*].id
        security_groups  = [aws_security_group.service["admin"].id]
        assign_public_ip = false
      }
    }

    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "stage7" {
  for_each            = local.eu_stage7_alarms
  alarm_name          = "eu-${each.key}"
  alarm_description   = each.value.about
  namespace           = "PQR/FreeCheck"
  metric_name         = each.value.metric
  statistic           = each.value.stat
  period              = each.value.period
  evaluation_periods  = each.value.periods
  threshold           = each.value.threshold
  comparison_operator = each.value.op
  treat_missing_data  = each.value.missing
  alarm_actions       = [local.topics[each.value.topic]]
}

resource "aws_cloudwatch_metric_alarm" "region_freshness" {
  for_each            = local.probe_regs
  alarm_name          = "eu-freshness-below-99-5-${each.key}"
  alarm_description   = "EU: fewer than 99.5% of TLS endpoints observed from ${each.value} within 26 hours for three hours (docs/runbooks/availability.md)"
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
  count               = local.eu_admin_defined ? 1 : 0
  name                = "measures-eu"
  schedule_expression = "cron(13 0 1 * ? *)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.app.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ containerOverrides = [{ name = "admin", command = ["measures", "record", "-by", "scheduler"] }] })

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.service["admin"].arn_without_revision
      launch_type         = "FARGATE"

      network_configuration {
        subnets          = aws_subnet.private[*].id
        security_groups  = [aws_security_group.service["admin"].id]
        assign_public_ip = false
      }
    }

    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}
