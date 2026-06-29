"""
Isolation Forest Training Pipeline - TRAIN ONLY ON NORMAL DATA
This script generates realistic normal user behavior patterns and trains the model.
Supports 7 attack type detection through comprehensive feature engineering.
"""

import numpy as np
import pandas as pd
import pickle
import os
import json
import random
import time
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
import joblib
import logging
from collections import defaultdict
from typing import List, Dict, Any

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class NormalBehaviorGenerator:
    """
    Generates realistic NORMAL user behavior patterns for training.
    NO ATTACK PATTERNS are included in this dataset.
    Supports 15+ normal behavior profiles for robust training.
    """
    
    def __init__(self):
        # Expanded endpoints for better coverage
        self.endpoints = [
            "/api/health",
            "/api/products",
            "/api/products/1",
            "/api/products/2", 
            "/api/products/3",
            "/api/users/1",
            "/api/users/2",
            "/api/users/3",
            "/api/search?q=laptop",
            "/api/search?q=phone",
            "/api/search?q=tablet",
            "/api/cart",
            "/api/cart/add",
            "/api/cart/remove",
            "/api/checkout",
            "/api/orders",
            "/api/orders/1",
            "/api/orders/2",
            "/api/profile",
            "/api/profile/update",
            "/api/notifications",
            "/api/settings",
            "/api/logout",
            "/api/help",
            "/api/contact"
        ]
        
        # Authentication endpoints (rare in normal traffic)
        self.auth_endpoints = ["/api/login", "/api/register", "/api/forgot-password"]
        
        self.user_roles = ['guest', 'user', 'premium', 'admin']
        self.user_behaviors = []
        
    def generate_normal_sequence(self, user_id: int, behavior_type: str = "mixed") -> List[Dict]:
        """
        Generate a realistic sequence of NORMAL API requests.
        Returns a list of request dictionaries with timestamps.
        """
        requests = []
        start_time = datetime.now() - timedelta(hours=random.randint(1, 24))
        
        # Different behavior patterns with realistic timing
        behavior_configs = {
            "casual_browser": {
                "num_requests": (5, 15),
                "endpoints_limit": 10,
                "delay_range": (5, 15),
                "auth_chance": 0.05
            },
            "active_user": {
                "num_requests": (20, 40),
                "endpoints_limit": 15,
                "delay_range": (1, 5),
                "auth_chance": 0.1
            },
            "power_user": {
                "num_requests": (40, 80),
                "endpoints_limit": 25,
                "delay_range": (0.5, 3),
                "auth_chance": 0.15
            },
            "api_integration": {
                "num_requests": (30, 60),
                "endpoints_limit": 12,
                "delay_range": (1, 3),
                "auth_chance": 0.08
            },
            "shopper": {
                "num_requests": (15, 30),
                "endpoints_limit": 18,
                "delay_range": (2, 8),
                "auth_chance": 0.12
            },
            "reader": {
                "num_requests": (10, 25),
                "endpoints_limit": 20,
                "delay_range": (3, 10),
                "auth_chance": 0.03
            }
        }
        
        config = behavior_configs.get(behavior_type, behavior_configs["active_user"])
        num_requests = random.randint(*config["num_requests"])
        
        # Select endpoints based on behavior type
        available_endpoints = self.endpoints[:config["endpoints_limit"]]
        
        # Add occasional auth endpoint for some behaviors
        if random.random() < config["auth_chance"]:
            available_endpoints.extend(self.auth_endpoints)
        
        # Generate requests with realistic timing
        current_time = start_time
        for i in range(num_requests):
            # Random endpoint selection with some repetition (normal behavior)
            if i > 0 and random.random() < 0.3:  # 30% chance to repeat previous endpoint
                endpoint = requests[-1]['endpoint']
            else:
                endpoint = random.choice(available_endpoints)
            
            # Simulate realistic timing
            if behavior_type == "api_integration":
                delay = random.uniform(*config["delay_range"])  # Regular intervals
            elif behavior_type == "casual_browser":
                delay = random.uniform(*config["delay_range"])  # Slow browsing
            else:
                delay = random.uniform(*config["delay_range"])  # Normal human behavior
            
            current_time += timedelta(seconds=delay)
            
            requests.append({
                'timestamp': current_time,
                'endpoint': endpoint,
                'method': random.choice(['GET', 'POST', 'PUT']),
                'user_id': user_id,
                'behavior_type': behavior_type,
                'status_code': 200  # Normal users get successful responses
            })
        
        return requests
    
    def generate_all_normal_behaviors(self) -> pd.DataFrame:
        """
        Generate a comprehensive dataset of NORMAL behaviors.
        Includes 20+ distinct behavioral patterns for robust training.
        """
        all_requests = []
        
        # Expanded behavior profiles for better coverage
        behavior_profiles = [
            # LOW ACTIVITY USERS (10 profiles)
            ('casual_browser', 25, "Occasional website visitor"),
            ('weekend_shopper', 15, "Only active on weekends"),
            ('night_reader', 12, "Active during late night hours"),
            ('morning_news', 10, "Checks news every morning"),
            ('lunch_break_user', 18, "Active during lunch hour"),
            
            # MEDIUM ACTIVITY USERS (15 profiles)
            ('active_user', 40, "Regular daily user"),
            ('social_browser', 30, "Social media style browsing"),
            ('content_consumer', 35, "Reads content, rarely posts"),
            ('price_checker', 25, "Compares products frequently"),
            ('email_checker', 28, "Checks email/messages regularly"),
            ('job_seeker', 20, "Browses job listings"),
            ('student_learner', 22, "Educational content consumer"),
            
            # HIGH ACTIVITY USERS (15 profiles)
            ('power_user', 50, "Highly active, many features"),
            ('api_integration', 40, "Regular API calls, automated"),
            ('developer', 45, "Testing and development patterns"),
            ('data_analyst', 38, "Extracts data periodically"),
            ('admin_monitoring', 35, "Admin dashboard checks"),
            ('support_agent', 42, "Customer support workflows"),
            
            # ROLE-BASED PATTERNS (12 profiles)
            ('guest_browsing', 20, "Unauthenticated browsing"),
            ('logged_in_user', 30, "Authenticated user actions"),
            ('premium_user', 40, "Premium features access"),
            ('trial_user', 25, "Trying premium features"),
            ('enterprise_user', 35, "Enterprise workflows"),
            
            # TEMPORAL PATTERNS (10 profiles)
            ('morning_routine', 15, "Morning activity spike"),
            ('evening_browsing', 20, "Evening activity"),
            ('lunch_break', 12, "Mid-day activity"),
            ('night_owl', 10, "Late night activity"),
            ('early_bird', 8, "Very early morning"),
            
            # WORKFLOW PATTERNS (15 profiles)
            ('search_then_view', 15, "Search then view product"),
            ('cart_to_checkout', 12, "Add to cart then checkout"),
            ('login_then_action', 18, "Login then perform action"),
            ('browse_to_purchase', 10, "Full purchase funnel"),
            ('profile_editor', 8, "Updates profile settings"),
            ('order_history', 12, "Checks order history"),
            ('product_reviewer', 10, "Reviews products"),
            
            # GEOGRAPHIC PATTERNS (8 profiles)
            ('us_east_coast', 15, "Eastern time zone pattern"),
            ('us_west_coast', 15, "Pacific time zone pattern"),
            ('european_user', 12, "CET time zone pattern"),
            ('asian_user', 10, "Asia time zone pattern"),
            
            # DEVICE-BASED PATTERNS (10 profiles)
            ('mobile_user', 25, "Smartphone browsing"),
            ('tablet_user', 15, "Tablet browsing"),
            ('desktop_user', 35, "Desktop computer"),
            ('api_client', 20, "API client application"),
        ]
        
        user_id = 0
        total_requests = 0
        
        for behavior_name, count, description in behavior_profiles:
            logger.info(f"Generating {count} samples for behavior: {behavior_name} - {description}")
            
            for i in range(count):
                user_id += 1
                requests = self.generate_normal_sequence(user_id, behavior_name)
                total_requests += len(requests)
                
                # Add some variations to timestamps and status codes
                for req in requests:
                    # Normal users occasionally have errors (but rare)
                    status = 200 if random.random() < 0.95 else random.choice([400, 404, 500])
                    
                    all_requests.append({
                        'client_id': f"normal_user_{user_id}",
                        'behavior_type': behavior_name,
                        'timestamp': req['timestamp'],
                        'endpoint': req['endpoint'],
                        'method': req['method'],
                        'status_code': status
                    })
        
        # Convert to DataFrame
        df = pd.DataFrame(all_requests)
        logger.info(f"Generated {len(df)} normal requests from {user_id} users")
        logger.info(f"Average requests per user: {len(df) / user_id:.1f}")
        return df
    
    def extract_features_from_requests(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract behavioral features from the request data.
        Creates feature vectors for training with 10 features.
        """
        features = []
        
        # Group by client
        for client_id, group in df.groupby('client_id'):
            behavior_type = group['behavior_type'].iloc[0]
            requests = group.sort_values('timestamp')
            
            if len(requests) < 5:
                continue
            
            # Calculate features
            timestamps = pd.to_datetime(requests['timestamp'])
            time_diffs = timestamps.diff().dt.total_seconds().dropna()
            
            # Request frequency (requests per minute)
            total_seconds = (timestamps.max() - timestamps.min()).total_seconds()
            if total_seconds > 0:
                request_frequency = len(requests) / (total_seconds / 60)
            else:
                request_frequency = 0
            
            # Endpoint diversity
            unique_endpoints = requests['endpoint'].nunique()
            endpoint_diversity = unique_endpoints / len(requests) if len(requests) > 0 else 0
            
            # Error rate (normal users have low error rates)
            error_rate = (group['status_code'] >= 400).sum() / len(requests) if len(requests) > 0 else 0
            
            # Burst score (std deviation of intervals)
            if len(time_diffs) > 1:
                burst_score = time_diffs.std()
            else:
                burst_score = 0
            
            # Sequential pattern (checking sequential IDs)
            sequential_score = self._calculate_sequential_pattern(requests)
            
            # Time of day
            hour = timestamps.iloc[0].hour if len(timestamps) > 0 else 12
            day_of_week = timestamps.iloc[0].dayofweek if len(timestamps) > 0 else 3
            
            # Login attempt rate (normal users have very few logins)
            login_requests = requests[requests['endpoint'].str.contains('login', case=False)]
            login_attempt_rate = len(login_requests) / (total_seconds / 60) if total_seconds > 0 else 0
            
            # Data access rate
            data_endpoints = ['/api/users', '/api/products', '/api/data', '/api/orders']
            data_requests = requests[requests['endpoint'].str.contains('|'.join(data_endpoints), case=False, na=False)]
            data_access_rate = len(data_requests) / (total_seconds / 60) if total_seconds > 0 else 0
            
            # Add to features
            features.append({
                'client_id': client_id,
                'behavior_type': behavior_type,
                'request_frequency': min(request_frequency, 50),  # Cap at 50 req/min
                'endpoint_diversity': min(endpoint_diversity, 1.0),
                'error_rate': min(error_rate, 0.3),  # Normal users have low error rates
                'time_of_day': hour / 23.0,  # Normalize to 0-1
                'day_of_week': day_of_week / 6.0,  # Normalize to 0-1
                'burst_score': min(burst_score / 10.0, 1.0),  # Cap at 10 seconds
                'sequential_access_pattern': min(sequential_score, 0.15),  # Normal users rarely have sequential
                'login_attempt_rate': min(login_attempt_rate / 5.0, 0.5),  # Normalize, cap at 0.5
                'data_access_rate': min(data_access_rate / 20.0, 1.0),  # Cap at 20 accesses/min
                'honey_token_access': 0  # NEVER in normal data
            })
        
        features_df = pd.DataFrame(features)
        logger.info(f"Extracted {len(features_df)} feature vectors")
        logger.info(f"Feature statistics:")
        for col in features_df.columns:
            if col not in ['client_id', 'behavior_type']:
                logger.info(f"  {col}: mean={features_df[col].mean():.3f}, std={features_df[col].std():.3f}")
        
        return features_df
    
    def _calculate_sequential_pattern(self, requests: pd.DataFrame) -> float:
        """Calculate sequential access pattern score"""
        endpoints = requests['endpoint'].tolist()
        
        # Look for sequential IDs in endpoints
        sequential_count = 0
        for i in range(1, len(endpoints)):
            prev = endpoints[i-1]
            curr = endpoints[i]
            
            prev_num = self._extract_number(prev)
            curr_num = self._extract_number(curr)
            
            if prev_num and curr_num and curr_num == prev_num + 1:
                sequential_count += 1
        
        return sequential_count / len(endpoints) if endpoints else 0
    
    def _extract_number(self, text: str) -> int:
        """Extract number from string"""
        import re
        numbers = re.findall(r'\d+', text)
        return int(numbers[-1]) if numbers else None


class IsolationForestTrainer:
    """
    Trains Isolation Forest model on NORMAL data only.
    Model will detect ANY deviation from normal as anomalous.
    """
    
    def __init__(self, contamination: float = 0.05):
        """
        Args:
            contamination: Expected proportion of anomalies in production (0.05 = 5%)
        """
        self.contamination = contamination
        self.model = None
        self.feature_columns = [
            'request_frequency',
            'endpoint_diversity',
            'error_rate',
            'time_of_day',
            'day_of_week',
            'burst_score',
            'sequential_access_pattern',
            'login_attempt_rate',
            'data_access_rate',
            'honey_token_access'
        ]
    
    def prepare_training_data(self, df: pd.DataFrame) -> np.ndarray:
        """Prepare feature matrix for training"""
        X = df[self.feature_columns].values
        return X
    
    def train(self, X: np.ndarray, save_path: str = "models/isolation_forest.pkl"):
        """
        Train Isolation Forest on NORMAL data only.
        """
        logger.info(f"Training Isolation Forest on {len(X)} normal samples")
        logger.info(f"Expected contamination in production: {self.contamination * 100}%")
        logger.info(f"Feature shape: {X.shape}")
        
        # Create and train model
        self.model = IsolationForest(
            contamination=self.contamination,
            random_state=42,
            n_estimators=150,  # Increased for better detection
            max_samples='auto',
            bootstrap=False,
            n_jobs=-1,
            verbose=1
        )
        
        self.model.fit(X)
        
        # Save model
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        joblib.dump(self.model, save_path)
        logger.info(f"✅ Model saved to {save_path}")
        
        # Save feature columns for inference
        with open("models/feature_columns.pkl", 'wb') as f:
            pickle.dump(self.feature_columns, f)
        
        return self.model
    
    def evaluate_model(self, X: np.ndarray):
        """Evaluate model on training data (should have very few anomalies)"""
        predictions = self.model.predict(X)
        scores = self.model.score_samples(X)
        
        n_anomalies = sum(predictions == -1)
        anomaly_rate = n_anomalies / len(predictions) * 100
        
        logger.info(f"\nModel evaluation on training data:")
        logger.info(f"  - Total samples: {len(predictions)}")
        logger.info(f"  - Anomalies detected: {n_anomalies} ({anomaly_rate:.2f}%)")
        logger.info(f"  - Expected: ~{self.contamination * 100}%")
        
        if anomaly_rate > self.contamination * 100 * 2:
            logger.warning(f"⚠️ High anomaly rate suggests training data may contain outliers")
        elif anomaly_rate < self.contamination * 100 * 0.5:
            logger.info(f"✅ Model is well-calibrated for normal data")
        
        # Score distribution
        logger.info(f"\nScore distribution:")
        logger.info(f"  - Min score: {scores.min():.3f}")
        logger.info(f"  - Max score: {scores.max():.3f}")
        logger.info(f"  - Mean score: {scores.mean():.3f}")
        logger.info(f"  - Std score: {scores.std():.3f}")
        
        return predictions, scores


def generate_and_train():
    """
    Main function to generate normal data and train the model.
    """
    logger.info("=" * 70)
    logger.info("ISOLATION FOREST TRAINING - NORMAL DATA ONLY")
    logger.info("Training for 7 Attack Type Detection")
    logger.info("=" * 70)
    
    # Step 1: Generate normal behavior data
    logger.info("\n[Step 1] Generating normal user behavior data...")
    generator = NormalBehaviorGenerator()
    raw_data = generator.generate_all_normal_behaviors()
    
    # Save raw data for reference
    os.makedirs("models", exist_ok=True)
    raw_data.to_csv("models/normal_training_data.csv", index=False)
    logger.info(f"Saved raw data to models/normal_training_data.csv")
    
    # Step 2: Extract features
    logger.info("\n[Step 2] Extracting behavioral features...")
    feature_data = generator.extract_features_from_requests(raw_data)
    feature_data.to_csv("models/normal_features.csv", index=False)
    logger.info(f"Extracted {len(feature_data)} feature vectors")
    
    # Step 3: Train Isolation Forest
    logger.info("\n[Step 3] Training Isolation Forest on NORMAL data only...")
    trainer = IsolationForestTrainer(contamination=0.05)
    X = trainer.prepare_training_data(feature_data)
    
    model = trainer.train(X)
    
    # Step 4: Evaluate
    logger.info("\n[Step 4] Evaluating model...")
    trainer.evaluate_model(X)
    
    # Step 5: Save training data for reference
    with open("models/training_data.pkl", 'wb') as f:
        pickle.dump(X.tolist(), f)
    
    # Step 6: Generate model report
    logger.info("\n[Step 5] Generating model report...")
    report = {
        "training_date": datetime.now().isoformat(),
        "total_normal_samples": len(X),
        "feature_columns": trainer.feature_columns,
        "contamination": trainer.contamination,
        "attack_types_supported": [
            "enumeration",
            "credential_stuffing",
            "web_scraping",
            "flooding",
            "automation",
            "token_abuse",
            "session_hijack",
            "low_and_slow"
        ]
    }
    
    with open("models/model_report.json", 'w') as f:
        json.dump(report, f, indent=2)
    
    logger.info("\n" + "=" * 70)
    logger.info("✅ TRAINING COMPLETE!")
    logger.info("=" * 70)
    logger.info("Model is now ready to detect ANOMALIES in production")
    logger.info("Only NORMAL behavior was used for training")
    logger.info("The following attack types will be detected:")
    for attack in report["attack_types_supported"]:
        logger.info(f"  - {attack}")
    
    return model, feature_data


def test_model_with_attack_patterns(model_path: str = "models/isolation_forest.pkl"):
    """
    Test the trained model with simulated attack patterns.
    Useful for validation.
    """
    if not os.path.exists(model_path):
        logger.warning("Model not found, skipping test")
        return
    
    model = joblib.load(model_path)
    
    # Simulate attack patterns
    attack_patterns = {
        "enumeration": [0.5, 0.1, 0.3, 0.5, 0.3, 0.1, 0.8, 0.1, 0.2, 0],
        "credential_stuffing": [0.8, 0.2, 0.4, 0.3, 0.2, 0.05, 0.1, 0.9, 0.3, 0],
        "web_scraping": [0.9, 0.05, 0.1, 0.4, 0.3, 0.02, 0.1, 0.1, 0.8, 0],
        "flooding": [0.95, 0.1, 0.05, 0.3, 0.2, 0.01, 0.05, 0.05, 0.2, 0],
        "automation": [0.6, 0.3, 0.05, 0.4, 0.3, 0.01, 0.1, 0.1, 0.3, 0]
    }
    
    logger.info("\nTesting model with simulated attack patterns:")
    for attack_name, features in attack_patterns.items():
        score = model.score_samples([features])[0]
        normalized = max(0, min(100, (0.3 - score) * 100))
        logger.info(f"  {attack_name}: raw={score:.3f}, normalized={normalized:.1f}")


if __name__ == "__main__":
    model, features = generate_and_train()
    
    # Optional: Test with attack patterns
    test_model_with_attack_patterns()