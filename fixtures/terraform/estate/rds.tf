resource "aws_db_instance" "app" {
  identifier                  = "nimbus-estate-app"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "app_admin"
  manage_master_user_password = true
  storage_encrypted           = false
  deletion_protection         = false
  backup_retention_period     = 0
  skip_final_snapshot         = true
}

resource "aws_rds_cluster" "analytics" {
  cluster_identifier          = "nimbus-estate-analytics"
  engine                      = "aurora-postgresql"
  master_username             = "analytics_admin"
  manage_master_user_password = true
  skip_final_snapshot         = true
}

resource "aws_rds_cluster_instance" "analytics_1" {
  identifier         = "nimbus-estate-analytics-1"
  cluster_identifier = aws_rds_cluster.analytics.id
  instance_class     = "db.r6g.large"
  engine             = aws_rds_cluster.analytics.engine
}
