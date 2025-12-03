package app;

import javafx.application.Application;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.stage.Stage;

public class PhishingDetectorApp extends Application {

    // evaluates URLs for phishing risk
    private final PhishingUrlAnalyzer analyzer = new PhishingUrlAnalyzer();

    @Override
    public void start(Stage stage) {

        // Top of the UI label
        Label title = new Label("Phishing URL Detector");
        title.setStyle("-fx-font-size: 22px; -fx-font-weight: bold;");

        // Text field where the user enters the URL
        TextField urlInput = new TextField();
        urlInput.setPromptText("Enter a URL to analyze...");

        // Analyze button
        Button analyzeBtn = new Button("Analyze");
        analyzeBtn.setStyle("-fx-background-color: #0078ff; -fx-text-fill: white;");

        // Displays the color-coded risk level
        Label riskLabel = new Label("");
        riskLabel.setStyle("-fx-font-size: 16px; -fx-font-weight: bold;");

        // where the detailed URL report is displayed
        TextArea output = new TextArea();
        output.setEditable(false);
        output.setWrapText(true);
        output.setStyle("-fx-font-family: Consolas;");

        // When the user clicks Analyze:
        analyzeBtn.setOnAction(e -> {
            String text = urlInput.getText().trim();

            if (text.isEmpty()) {
                output.setText("Please enter a URL.");
                riskLabel.setText("");
                return;
            }

            // Run phishing analysis
            UrlReport report = analyzer.analyze(text);

            // Show text report
            output.setText(report.toString());

            // Color-coded risk level
            switch (report.getRiskLevel()) {
                case "LOW":
                    riskLabel.setText("LOW RISK");
                    riskLabel.setTextFill(Color.web("#2ecc71")); // green
                    break;

                case "MEDIUM":
                    riskLabel.setText("MEDIUM RISK");
                    riskLabel.setTextFill(Color.web("#f1c40f")); // yellow
                    break;

                case "HIGH":
                    riskLabel.setText("HIGH RISK");
                    riskLabel.setTextFill(Color.web("#e74c3c")); // red
                    break;
            }
        });

        // Main layout container
        VBox layout = new VBox(15, title, urlInput, analyzeBtn, riskLabel, output);
        layout.setPadding(new Insets(20));
        layout.setAlignment(Pos.TOP_CENTER);

        // Main window
        Scene scene = new Scene(layout, 700, 520);
        stage.setTitle("Phishing Detector - JavaFX");
        stage.setScene(scene);
        stage.show();
    }

    // Launch JavaFX application
    public static void main(String[] args) {
        launch(args);
    }
}
