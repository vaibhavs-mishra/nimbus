resource "aws_rds_cluster" "orders" {
  cluster_identifier = "orders-aurora"
  engine             = "aurora-postgresql"
}

resource "aws_neptune_cluster" "graph" {
  cluster_identifier = "graph-neptune"
  engine             = "neptune"
}
