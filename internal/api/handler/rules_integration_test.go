//go:build integration

package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/compliance-framework/api/internal/api"
	"github.com/compliance-framework/api/internal/service/rules"
	"github.com/compliance-framework/api/internal/tests"
	"github.com/stretchr/testify/suite"
	"go.uber.org/zap"
)

func TestRulesApi(t *testing.T) {
	suite.Run(t, new(RulesApiIntegrationSuite))
}

type RulesApiIntegrationSuite struct {
	tests.IntegrationTestSuite
	server *api.Server
	logger *zap.SugaredLogger
}

func (suite *RulesApiIntegrationSuite) SetupSuite() {
	suite.IntegrationTestSuite.SetupSuite()
	logger, _ := zap.NewDevelopment()
	suite.logger = logger.Sugar()
	metrics := api.NewMetricsHandler(context.Background(), suite.logger)
	suite.server = api.NewServer(context.Background(), suite.logger, suite.Config, metrics)
	RegisterHandlers(suite.server, suite.logger, suite.DB, suite.Config, &APIServices{})
}

func (suite *RulesApiIntegrationSuite) SetupTest() {
	suite.Require().NoError(suite.Migrator.Refresh())
}

func (suite *RulesApiIntegrationSuite) do(method, path string, body any) *httptest.ResponseRecorder {
	token, err := suite.GetAuthToken()
	suite.Require().NoError(err)
	var raw []byte
	if body != nil {
		raw, err = json.Marshal(body)
		suite.Require().NoError(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	suite.server.E().ServeHTTP(rec, req)
	return rec
}

func (suite *RulesApiIntegrationSuite) TestSources() {
	rec := suite.do("GET", "/api/rules/sources", nil)
	suite.Require().Equal(200, rec.Code, rec.Body.String())
	var resp GenericDataListResponse[rules.Source]
	suite.Require().NoError(json.Unmarshal(rec.Body.Bytes(), &resp))
	suite.Require().Len(resp.Data, 1)
	suite.Equal("evidence", resp.Data[0].Name)
	suite.Equal([]string{"state"}, resp.Data[0].Kinds)
	suite.NotEmpty(resp.Data[0].Types)
}

func (suite *RulesApiIntegrationSuite) TestSourcesNeedsAuth() {
	req := httptest.NewRequest("GET", "/api/rules/sources", nil)
	rec := httptest.NewRecorder()
	suite.server.E().ServeHTTP(rec, req)
	suite.Equal(401, rec.Code)
}
