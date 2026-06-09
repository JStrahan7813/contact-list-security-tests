const { defineConfig } = require("cypress");

module.exports = defineConfig({
  e2e: {
    setupNodeEvents(on, config) {
      // implement node event listeners here
    },
    // This tells Cypress where to look for your test files
    specPattern: "cypress/e2e/**/*.cy.{js,jsx,ts,tsx}",

    // FIX: Tells Cypress we don't need a global support file for this project
    supportFile: false
  },
});