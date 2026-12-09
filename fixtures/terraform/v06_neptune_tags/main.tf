resource "aws_neptune_cluster" "graph" {
  cluster_identifier = var.graph_identifier
  engine             = "neptune"
}
