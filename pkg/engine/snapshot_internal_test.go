package engine

import (
	"testing"

	"github.com/stretchr/testify/suite"
	corev1 "k8s.io/api/core/v1"
)

type SnapshotSuite struct {
	suite.Suite
}

func TestSnapshotSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(SnapshotSuite))
}

func (s *SnapshotSuite) TestNamespaceLabelsAddTheNameLabel() {
	snap := Snapshot{Namespaces: []corev1.Namespace{{
		Name: "shop", Labels: map[string]string{"team": "a"},
	}}}

	lbls, complete := snap.namespaceLabels("shop")

	s.True(complete)
	s.Equal(map[string]string{"team": "a", "kubernetes.io/metadata.name": "shop"}, lbls)
	s.Equal(map[string]string{"team": "a"}, snap.Namespaces[0].Labels, "the snapshot is not modified")
}

func (s *SnapshotSuite) TestNamespaceWithoutLabels() {
	snap := Snapshot{Namespaces: []corev1.Namespace{{Name: "shop"}}}

	lbls, complete := snap.namespaceLabels("shop")

	s.True(complete)
	s.Equal(map[string]string{"kubernetes.io/metadata.name": "shop"}, lbls)
}

func (s *SnapshotSuite) TestNameLabelWinsOverAConflictingValue() {
	snap := Snapshot{Namespaces: []corev1.Namespace{{
		Name: "shop", Labels: map[string]string{"kubernetes.io/metadata.name": "other"},
	}}}

	lbls, _ := snap.namespaceLabels("shop")

	s.Equal("shop", lbls["kubernetes.io/metadata.name"])
}

func (s *SnapshotSuite) TestUnreadNamespaceKnowsOnlyItsName() {
	snap := Snapshot{Gaps: []Gap{{Kind: "Namespace", Name: "db"}}}

	lbls, complete := snap.namespaceLabels("db")

	s.False(complete)
	s.Equal(map[string]string{"kubernetes.io/metadata.name": "db"}, lbls)
}
