const { defineConfig } = require("cypress");

module.exports = defineConfig({
  e2e: {
    // CaptchaWidgetCypressTest sets the real base URL through CYPRESS_baseUrl.
    baseUrl: "http://localhost:8080/auth/",
    reporter: "cypress-multi-reporters",
    reporterOptions: { configFile: "reporter-config.json" },
    video: false,
    screenshotOnRunFailure: false,
  },
});
