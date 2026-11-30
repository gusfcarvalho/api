//go:build integration

package rules_test

import (
	"context"
	"testing"
	"time"

	"github.com/compliance-framework/api/internal/service/relational"
	riskrel "github.com/compliance-framework/api/internal/service/relational/risks"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	oscalTypes_1_1_3 "github.com/defenseunicorns/go-oscal/src/types/oscal-1-1-3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
	"gorm.io/datatypes"
)

func TestEvidenceSubjectIntegration(t *testing.T) {
	suite.Run(t, new(EvidenceSubjectSuite))
}

type EvidenceSubjectSuite struct {
	tests.IntegrationTestSuite
}

func (s *EvidenceSubjectSuite) SetupTest() {
	s.Require().NoError(s.Migrator.Refresh())
}

func (s *EvidenceSubjectSuite) TestBuildsFromLatestEvidence() {
	stream := uuid.New()
	defined := uuid.New()
	base := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	expires := base.Add(24 * time.Hour)

	s.Require().NoError(s.DB.Create(&riskrel.ComponentDefinitionLabel{DefinedComponentID: defined, ComponentDefinitionID: uuid.New(), Key: "repository", Value: "repo-1"}).Error)

	older := relational.Evidence{
		UUID: stream, Title: "old", Start: base.Add(-2 * time.Hour), End: base.Add(-time.Hour),
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "satisfied"}),
		Labels: []relational.Labels{{Name: "team", Value: "core"}},
	}
	s.Require().NoError(s.DB.Create(&older).Error)
	latest := relational.Evidence{
		UUID: stream, Title: "Branch protection", Start: base.Add(-time.Minute), End: base, Expires: &expires,
		Status: datatypes.NewJSONType(oscalTypes_1_1_3.ObjectiveStatus{State: "not-satisfied"}),
		Labels: []relational.Labels{{Name: "team", Value: "payments"}, {Name: "owner", Value: "U1"}},
		SubjectReferences: []relational.EvidenceSubjectReference{{
			SubjectUUID: defined, Type: "component", Title: "repo-1", Source: relational.EvidenceSubjectSourceTemplate,
			Props: datatypes.NewJSONSlice([]relational.Prop{{Name: "kind", Value: "repo"}}),
			Links: datatypes.NewJSONSlice([]relational.Link{{Href: "https://github.com/acme/repo-1", Rel: "source"}}),
		}},
	}
	s.Require().NoError(s.DB.Create(&latest).Error)

	doc, err := rules.EvidenceSubjectFor(context.Background(), s.DB, stream)
	s.Require().NoError(err)
	s.Require().NotNil(doc)
	s.Equal(stream.String(), doc.ID)
	s.Equal("Branch protection", doc.Title)
	s.Equal("not-satisfied", doc.Status)
	s.Equal(map[string]string{"team": "payments", "owner": "U1"}, doc.Labels)
	s.True(doc.End.Equal(base))
	s.True(doc.Expires.Equal(expires))
	s.Require().Len(doc.Subjects, 1)
	s.Equal(defined.String(), doc.Subjects[0].ID)
	s.Equal("repo", doc.Subjects[0].Props[0].Value)
	s.Equal("source", doc.Subjects[0].Links[0].Rel)
	s.Require().Len(doc.Components, 1)
	s.Equal(map[string]string{"repository": "repo-1"}, doc.Components[0].Labels)

	// The document evaluates.
	env, err := rules.NewEvidenceEnv(0)
	s.Require().NoError(err)
	c, err := env.Compile(rules.ExprTarget, `subject.components.filter(c, "repository" in c.labels).map(c, "github-repo:github.com/acme/" + c.labels["repository"])`)
	s.Require().NoError(err)
	targets, err := c.EvalTargets(rules.Activation{Subject: doc})
	s.Require().NoError(err)
	s.Equal([]string{"github-repo:github.com/acme/repo-1"}, targets)
}

func (s *EvidenceSubjectSuite) TestMissingStreamAndPaging() {
	doc, err := rules.EvidenceSubjectFor(context.Background(), s.DB, uuid.New())
	s.Require().NoError(err)
	s.Nil(doc)

	var streams []uuid.UUID
	for range 3 {
		id := uuid.New()
		streams = append(streams, id)
		s.Require().NoError(s.DB.Create(&relational.Evidence{UUID: id, Title: "t", Start: time.Now(), End: time.Now()}).Error)
	}
	page, err := rules.EvidenceStreamPage(context.Background(), s.DB, uuid.Nil, 2)
	s.Require().NoError(err)
	s.Len(page, 2)
	rest, err := rules.EvidenceStreamPage(context.Background(), s.DB, page[1], 2)
	s.Require().NoError(err)
	s.Len(rest, 1)
	s.ElementsMatch(streams, append(page, rest...))

	docs, err := rules.EvidenceSubjects(context.Background(), s.DB, streams)
	s.Require().NoError(err)
	s.Len(docs, 3)
}
