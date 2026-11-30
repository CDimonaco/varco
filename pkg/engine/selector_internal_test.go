package engine

import (
	"testing"

	"github.com/stretchr/testify/suite"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type SelectorSuite struct {
	suite.Suite
}

func TestSelectorSuite(t *testing.T) {
	t.Parallel()
	suite.Run(t, new(SelectorSuite))
}

func (s *SelectorSuite) TestNilMatchesNothingAndEmptyMatchesEverything() {
	lbls := map[string]string{"app": "web"}

	got, err := selectorMatches(nil, lbls)
	s.Require().NoError(err)
	s.False(got, "a nil selector is an absent field; callers give it its per-field meaning")

	got, err = selectorMatches(&metav1.LabelSelector{}, lbls)
	s.Require().NoError(err)
	s.True(got)

	got, err = selectorMatches(&metav1.LabelSelector{}, nil)
	s.Require().NoError(err)
	s.True(got, "empty selector matches an object without labels")
}

func (s *SelectorSuite) TestMatchLabelsAndExpressions() {
	lbls := map[string]string{"app": "web", "tier": "front"}
	cases := map[string]struct {
		sel  metav1.LabelSelector
		want bool
	}{
		"matchLabels hit":   {metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}, true},
		"matchLabels miss":  {metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}, false},
		"In hit":            {expr("tier", metav1.LabelSelectorOpIn, "front", "back"), true},
		"In miss":           {expr("tier", metav1.LabelSelectorOpIn, "back"), false},
		"NotIn hit":         {expr("tier", metav1.LabelSelectorOpNotIn, "back"), true},
		"NotIn miss":        {expr("tier", metav1.LabelSelectorOpNotIn, "front"), false},
		"NotIn absent key":  {expr("zone", metav1.LabelSelectorOpNotIn, "a"), true},
		"Exists hit":        {expr("app", metav1.LabelSelectorOpExists), true},
		"Exists miss":       {expr("zone", metav1.LabelSelectorOpExists), false},
		"DoesNotExist hit":  {expr("zone", metav1.LabelSelectorOpDoesNotExist), true},
		"DoesNotExist miss": {expr("app", metav1.LabelSelectorOpDoesNotExist), false},
		"labels and expressions both required": {
			metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "web"},
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"back"}},
				},
			},
			false,
		},
	}
	for name, tc := range cases {
		s.Run(name, func() {
			got, err := selectorMatches(&tc.sel, lbls)
			s.Require().NoError(err)
			s.Equal(tc.want, got)
		})
	}
}

func (s *SelectorSuite) TestInvalidSelectorIsAnError() {
	got, err := selectorMatches(&metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Near"}},
	}, nil)

	s.Require().Error(err)
	s.False(got)
}

func expr(key string, op metav1.LabelSelectorOperator, values ...string) metav1.LabelSelector {
	return metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: key, Operator: op, Values: values}},
	}
}
